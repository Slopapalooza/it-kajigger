//! The first installation of Chocolatey on a device, into a folder that is closed from the moment it exists.
//!
//! Chocolatey goes into a folder under `%ProgramData%`, where every user may add to a folder until it has rules of its
//! own. Chocolatey's installer makes that folder, sets its rules, copies its files, and loads scripts from it. The agent
//! makes the folder instead, with its rules from the first moment: administrators and SYSTEM change it, users read.
//!
//! It cannot do so beforehand, because the installer (`install.ps1`) installs nothing when the folder exists, even an
//! empty one. The installer's order leaves room for it, though:
//!
//! 1. It looks for an existing installation, and ends when it finds one or the folder.
//! 2. It makes its work folder, `chocolatey\chocoInstall` in `%TEMP%`.
//! 3. It downloads Chocolatey's package into the work folder and unpacks it there.
//! 4. It runs the package's own setup, which takes the installation folder as it finds it and makes one only when there
//!    is none (`chocolateysetup.psm1`, read in version 2.6.0).
//!
//! So the installer runs with a `%TEMP%` of its own ([`WorkArea`]), and the agent makes the installation folder as soon
//! as the work folder appears ([`run`]). When something else made the installation folder by then, the installer is
//! stopped: Chocolatey gets a folder that was closed from the start, or is not installed.
//!
//! Jobs run side by side, and several may need Chocolatey on a new device. One of them installs it while the others wait
//! ([`find_or_install`]): two installations at once would each find the other's folder.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::sync::Mutex;
use tokio::time::MissedTickBehavior;

use crate::platform::{self, DirAcl};

/// How often [`run`] looks for the work folder. The installer has a download of several megabytes, its unpacking, and
/// the start of the setup between making the work folder and using the installation folder.
const LOOK_EVERY: Duration = Duration::from_millis(20);

/// Held while a job looks for Chocolatey and installs it, by one job in the whole agent.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// Finds Chocolatey with `locate`, or runs `install` and looks again. Only one job at a time does this; `waiting` is
/// called in one that has to wait. A job that waited looks first, so it finds what the job before it installed, or
/// installs it itself when that job did not get to the end.
pub async fn find_or_install<E>(
    locate: impl Fn() -> Result<Option<PathBuf>, E>,
    install: impl Future<Output = Result<(), E>>,
    waiting: impl FnOnce(),
) -> Result<Option<PathBuf>, E> {
    // Released when this returns or is dropped with its job.
    let _one = match ONE_AT_A_TIME.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            waiting();
            ONE_AT_A_TIME.lock().await
        }
    };
    if let Some(found) = locate()? {
        return Ok(Some(found));
    }
    install.await?;
    locate()
}

/// Whether anything has the name `path`: a link that leads nowhere counts too.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Makes the installation folder: administrators and SYSTEM change it, users read it and run what is in it. These are
/// the rules Chocolatey's own setup gives it. Fails when anything has the name.
pub fn make_closed(target: &Path) -> io::Result<()> {
    platform::create_dir_with_rules(target, DirAcl::PublicRead)
}

/// Before the installer starts: nothing may have the name of the installation folder, not even an empty folder. The agent
/// removes none it did not make in the same run, because it cannot tell whose it is.
pub fn check_free(target: &Path) -> Result<()> {
    if exists(target) {
        bail!(
            "{} exists but has no choco.exe, and Chocolatey's installer does not install into a folder that exists. Have an administrator check what is in it and remove or rename it, then try again",
            target.display()
        );
    }
    Ok(())
}

/// The installation folder once [`run`] made it. When the run is over, or dropped with its job, it is removed again if
/// the installer has put nothing in it: left behind, it would keep the installer from ever trying again.
struct Made<'a> {
    target: &'a Path,
    made: bool,
}

impl Drop for Made<'_> {
    fn drop(&mut self) {
        if self.made {
            // Only an empty folder can be removed this way.
            let _ = std::fs::remove_dir(self.target);
        }
    }
}

/// The installer's own `%TEMP%`: a new folder that only SYSTEM and administrators can use, removed when this is
/// dropped. A new one for each run, because the work folder of an earlier run would look like the start of this one.
pub struct WorkArea(PathBuf);

impl WorkArea {
    /// Makes it in `base`, a folder that is private already.
    pub fn new(base: &Path) -> Result<WorkArea> {
        let dir = base.join(&uuid::Uuid::new_v4().as_simple().to_string()[..8]);
        let made = platform::create_dir_with_rules(&dir, DirAcl::Private);
        made.map_err(|e| anyhow!("could not make a temporary folder for Chocolatey: {e}"))?;
        let area = WorkArea(dir);
        platform::check_trusted_folder(&area.0)
            .map_err(|e| anyhow!("the temporary folder for Chocolatey is not used: {e}"))?;
        Ok(area)
    }

    /// What `%TEMP%` is for the installer.
    pub fn dir(&self) -> &Path {
        &self.0
    }

    /// The folder the installer makes there once it has decided to install.
    pub fn work_folder(&self) -> PathBuf {
        work_folder(&self.0)
    }
}

fn work_folder(temp: &Path) -> PathBuf {
    temp.join("chocolatey").join("chocoInstall")
}

impl Drop for WorkArea {
    fn drop(&mut self) {
        let path = std::mem::take(&mut self.0);
        if std::fs::remove_dir_all(&path).is_ok() {
            return;
        }
        // Windows takes a moment to close the files of an installer that was stopped. What is still there after a few
        // seconds goes when the service starts next, with everything else in the temporary folder.
        std::thread::spawn(move || {
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(250));
                if std::fs::remove_dir_all(&path).is_ok() || !exists(&path) {
                    return;
                }
            }
            log::warn!(target: "choco", "could not remove {}", path.display());
        });
    }
}

/// Runs `installer` and gives it `target` to install into: made by `make` as soon as `work` exists, and judged by
/// `check` right after, before anything is in it. Returns what the installer returned, which says nothing yet about
/// whether Chocolatey is there: an installer that ends early leaves no `target` behind, or the empty one it was given,
/// which is removed again.
///
/// The error is the reason the installer was stopped: something else made `target`, or the installer uses it without
/// having made its work folder first. Dropping `installer` has to end its processes, also in the first moments
/// ([`crate::proc::Command::tied`]).
pub async fn run<T>(
    target: &Path,
    work: &Path,
    make: impl Fn(&Path) -> io::Result<()>,
    check: impl Fn(&Path) -> io::Result<()>,
    installer: impl Future<Output = T>,
) -> Result<T> {
    let mut folder = Made { target, made: false };
    // The installer is dropped before `folder`, whichever way this ends.
    watch(target, work, make, check, installer, &mut folder.made).await
}

async fn watch<T>(
    target: &Path,
    work: &Path,
    make: impl Fn(&Path) -> io::Result<()>,
    check: impl Fn(&Path) -> io::Result<()>,
    installer: impl Future<Output = T>,
    made: &mut bool,
) -> Result<T> {
    let in_the_way = || {
        anyhow!(
            "{} appeared while Chocolatey's installer was starting, and the agent did not make it, so the installer was stopped. Have an administrator look at the folder and remove it, then try again",
            target.display()
        )
    };
    let mut installer = std::pin::pin!(installer);
    let mut look = tokio::time::interval(LOOK_EVERY);
    look.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            ended = &mut installer => {
                if !*made && exists(target) {
                    return Err(in_the_way());
                }
                return Ok(ended);
            }
            _ = look.tick(), if !*made => {
                // An installer that uses the folder without its work folder does not work as described above.
                if exists(target) {
                    return Err(in_the_way());
                }
                if !exists(work) {
                    continue;
                }
                match make(target) {
                    Ok(()) => *made = true,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(in_the_way()),
                    Err(e) => bail!(
                        "{} could not be made for Chocolatey ({e}), so its installer was stopped",
                        target.display()
                    ),
                }
                check(target).map_err(|e| {
                    anyhow!("the new folder for Chocolatey is not used ({e}), so its installer was stopped")
                })?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A device for one test: a temporary folder with room for the installer's `%TEMP%` and the installation folder.
    struct Device {
        root: PathBuf,
        temp: PathBuf,
        target: PathBuf,
    }

    impl Device {
        fn new() -> Device {
            let root = std::env::temp_dir().join(format!("kajigger-first-{}", uuid::Uuid::new_v4().as_simple()));
            let temp = root.join("temp");
            std::fs::create_dir_all(&temp).expect("mkdir");
            let target = root.join("chocolatey");
            Device { root, temp, target }
        }
        fn work(&self) -> PathBuf {
            work_folder(&self.temp)
        }
        fn stopped(&self) -> bool {
            !self.root.join("ended").exists()
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const STEP: Duration = Duration::from_millis(150);

    /// Stands in for Chocolatey's installer: the same steps in the same order, with a pause where the real one starts
    /// up, downloads, and unpacks. `between` runs after it looked for the folder and before it makes its work folder.
    async fn installer(d: &Device, between: impl FnOnce(), download_works: bool) -> i32 {
        tokio::time::sleep(STEP).await;
        let code = if exists(&d.target) {
            0 // "Files from a previous installation of Chocolatey were found": a warning, and no error
        } else {
            between();
            std::fs::create_dir_all(d.work()).expect("work folder");
            tokio::time::sleep(STEP).await;
            if download_works {
                std::fs::create_dir_all(&d.target).expect("installation folder");
                std::fs::write(d.target.join("choco.exe"), b"MZ").expect("choco.exe");
                0
            } else {
                1
            }
        };
        std::fs::write(d.root.join("ended"), b"").expect("mark");
        code
    }

    fn never(_: &Path) -> io::Result<()> {
        panic!("not expected to be called")
    }

    fn passes(_: &Path) -> io::Result<()> {
        Ok(())
    }

    #[tokio::test]
    async fn the_installer_finds_a_closed_folder_when_it_needs_one() {
        let d = Device::new();
        let steps = RefCell::new(Vec::new());
        let make = |p: &Path| {
            assert!(exists(&d.work()), "made before the installer had decided to install");
            steps.borrow_mut().push("made");
            std::fs::create_dir(p)
        };
        let check = |p: &Path| {
            assert_eq!(
                std::fs::read_dir(p).expect("list").count(),
                0,
                "judged after something was put in it"
            );
            steps.borrow_mut().push("judged");
            Ok(())
        };
        let code = run(&d.target, &d.work(), make, check, installer(&d, || {}, true)).await;
        assert_eq!(code.expect("runs to its end"), 0);
        assert_eq!(*steps.borrow(), ["made", "judged"]);
        assert!(d.target.join("choco.exe").is_file(), "what was installed stays");
    }

    #[tokio::test]
    async fn a_folder_that_was_there_before_stops_the_installation() {
        let d = Device::new();
        check_free(&d.target).expect("nothing there");
        // An empty one too: the agent did not make it in this run, so it stays, and the message says so.
        std::fs::create_dir(&d.target).expect("mkdir");
        let e = check_free(&d.target).expect_err("in the way").to_string();
        assert!(e.contains("has no choco.exe") && e.contains("then try again"), "{e}");
        assert!(exists(&d.target));
        // The installer does not get to run on either.
        std::fs::write(d.target.join("notes.txt"), b"x").expect("write");
        let e = run(&d.target, &d.work(), never, never, installer(&d, || {}, true)).await;
        let e = e.expect_err("stopped").to_string();
        assert!(
            e.contains("the agent did not make it") && e.contains("remove it, then try again"),
            "{e}"
        );
        assert!(d.stopped() && !exists(&d.work()));
        assert!(d.target.join("notes.txt").is_file(), "not the agent's to remove");
    }

    #[tokio::test]
    async fn a_folder_that_appears_in_between_stops_the_installer() {
        // Between the installer's look for the folder and its work folder.
        let d = Device::new();
        let someone = || {
            std::fs::create_dir(&d.target).expect("mkdir");
            std::fs::write(d.target.join("extra.txt"), b"x").expect("write");
        };
        let e = run(&d.target, &d.work(), never, never, installer(&d, someone, true)).await;
        assert!(e
            .expect_err("stopped")
            .to_string()
            .contains("the agent did not make it"));
        tokio::time::sleep(STEP * 2).await;
        assert!(d.stopped() && !d.target.join("choco.exe").exists());
        assert!(d.target.join("extra.txt").is_file(), "not the agent's to remove");

        // At the last moment: the agent finds the name taken when it makes the folder.
        let d = Device::new();
        let taken = |p: &Path| std::fs::create_dir(p).and_then(|()| std::fs::create_dir(p));
        let e = run(&d.target, &d.work(), taken, never, installer(&d, || {}, true)).await;
        assert!(e
            .expect_err("stopped")
            .to_string()
            .contains("the agent did not make it"));
        assert!(d.stopped() && exists(&d.target));
    }

    #[tokio::test]
    async fn an_installer_without_its_work_folder_installs_nothing() {
        // It ends by itself: no folder is made for it.
        let d = Device::new();
        let ends = async {
            tokio::time::sleep(STEP).await;
            0
        };
        let code = run(&d.target, &d.work(), never, never, ends).await;
        assert_eq!(code.expect("ended by itself"), 0);
        assert!(!exists(&d.target));
        // It works in another way than the agent knows, and makes the installation folder itself.
        let open_folder = async {
            std::fs::create_dir(&d.target).expect("mkdir");
            tokio::time::sleep(STEP).await;
            std::fs::write(d.root.join("ended"), b"").expect("mark");
        };
        let e = run(&d.target, &d.work(), never, never, open_folder).await;
        assert!(e
            .expect_err("stopped")
            .to_string()
            .contains("the agent did not make it"));
        assert!(d.stopped());
        std::fs::remove_dir(&d.target).expect("remove");
        // The same between two looks of the agent.
        let at_once = async { std::fs::create_dir(&d.target).expect("mkdir") };
        assert!(run(&d.target, &d.work(), never, never, at_once).await.is_err());
    }

    #[tokio::test]
    async fn an_installer_that_ends_early_leaves_no_empty_folder() {
        let d = Device::new();
        let made = |p: &Path| std::fs::create_dir(p);
        let code = run(&d.target, &d.work(), made, passes, installer(&d, || {}, false)).await;
        assert_eq!(code.expect("ended by itself"), 1);
        assert!(!exists(&d.target), "the next try would end at once");
        // So the next one can install.
        std::fs::remove_dir_all(&d.temp).expect("a temporary folder of its own");
        let code = run(&d.target, &d.work(), made, passes, installer(&d, || {}, true)).await;
        assert_eq!(code.expect("ended by itself"), 0);
        assert!(d.target.join("choco.exe").is_file());
    }

    #[tokio::test]
    async fn a_dropped_installation_leaves_no_empty_folder() {
        // The job ends at its time limit while the installer downloads.
        let d = Device::new();
        let made = |p: &Path| std::fs::create_dir(p);
        let downloading = async {
            std::fs::create_dir_all(d.work()).expect("work folder");
            while !exists(&d.target) {
                tokio::time::sleep(LOOK_EVERY).await;
            }
            std::fs::write(d.root.join("seen"), b"").expect("mark");
            std::future::pending::<()>().await;
        };
        let work = d.work();
        let run = run(&d.target, &work, made, passes, downloading);
        assert!(tokio::time::timeout(STEP * 4, run).await.is_err());
        assert!(d.root.join("seen").exists(), "the folder was there");
        assert!(!exists(&d.target));
    }

    /// What a job does on a device without Chocolatey, with the installer's stand-in. Returns whether it had to wait.
    async fn job(d: &Device, n: usize, download_works: bool) -> (Result<Option<PathBuf>, String>, bool) {
        // Each run of the installer has its own temporary folder.
        let work = work_folder(&d.temp.join(n.to_string()));
        let choco = d.target.join("choco.exe");
        let locate = || Ok(choco.is_file().then(|| choco.clone()));
        let install = async {
            check_free(&d.target).map_err(|e| e.to_string())?;
            let installer = async {
                std::fs::create_dir_all(&work).expect("work folder");
                if n == 0 {
                    // The download of the first job lasts until the other one has come and waits for it, however
                    // busy the PC is. When none ever waits, it goes on, and the test sees that in what the other
                    // job returns.
                    let other_waits = async {
                        while !d.root.join("waits").exists() {
                            tokio::time::sleep(LOOK_EVERY).await;
                        }
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(10), other_waits).await;
                }
                tokio::time::sleep(STEP * 2).await;
                if !download_works {
                    return 1;
                }
                // The setup makes the folder only when there is none.
                if !exists(&d.target) {
                    std::fs::write(d.root.join("open"), b"").expect("mark");
                    std::fs::create_dir(&d.target).expect("installation folder");
                }
                std::fs::write(&choco, b"MZ").expect("choco.exe");
                0
            };
            let made = |p: &Path| std::fs::create_dir(p);
            match run(&d.target, &work, made, passes, installer).await {
                Ok(0) => Ok(()),
                Ok(code) => Err(format!("exit code {code}")),
                Err(e) => Err(e.to_string()),
            }
        };
        let waited = std::cell::Cell::new(false);
        let waits = || {
            waited.set(true);
            std::fs::write(d.root.join("waits"), b"").expect("mark");
        };
        let found = find_or_install(locate, install, waits).await;
        (found, waited.get())
    }

    /// Only one job in the whole agent looks for Chocolatey, and all tests are one agent: the first job of one device
    /// would wait for a job of the other. So the tests with two jobs take turns.
    static ONE_DEVICE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs jobs on threads of their own, so they really work at the same time; the second starts a moment later, when
    /// the installer of the first has begun, and that installer downloads until the second waits for it.
    fn side_by_side(d: &Device, first_works: bool) -> [(Result<Option<PathBuf>, String>, bool); 2] {
        let _turn = ONE_DEVICE.lock().unwrap_or_else(|e| e.into_inner());
        let first_began = work_folder(&d.temp.join("0"));
        let on_a_thread = |n: usize, works: bool| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let at_its_time = async {
                    if n > 0 {
                        while !exists(&first_began) {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                    job(d, n, works).await
                };
                tokio::time::timeout(Duration::from_secs(30), at_its_time)
                    .await
                    .expect("no job waits forever")
            })
        };
        std::thread::scope(|s| {
            let first = s.spawn(|| on_a_thread(0, first_works));
            let second = s.spawn(|| on_a_thread(1, true));
            [first.join().expect("first"), second.join().expect("second")]
        })
    }

    #[test]
    fn two_jobs_at_the_same_time_install_it_once() {
        let d = Device::new();
        let choco = d.target.join("choco.exe");
        let [first, second] = side_by_side(&d, true);
        assert_eq!(first, (Ok(Some(choco.clone())), false));
        assert_eq!(second, (Ok(Some(choco)), true), "the second waits and finds it");
        assert!(
            !d.root.join("open").exists(),
            "the installer had to make the folder itself"
        );
        assert!(!d.temp.join("1").exists(), "the second started an installer");
    }

    #[test]
    fn a_job_that_waited_for_one_that_failed_installs_it_itself() {
        let d = Device::new();
        let [first, second] = side_by_side(&d, false);
        assert_eq!(first, (Err("exit code 1".to_string()), false));
        assert_eq!(second, (Ok(Some(d.target.join("choco.exe"))), true));
        assert!(
            !d.root.join("open").exists(),
            "the installer had to make the folder itself"
        );
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_used_stops_the_installer() {
        let d = Device::new();
        let refused = |_: &Path| Err(io::Error::other("can be changed by a user"));
        let e = run(
            &d.target,
            &d.work(),
            |p| std::fs::create_dir(p),
            refused,
            installer(&d, || {}, true),
        )
        .await;
        assert!(e.expect_err("stopped").to_string().contains("can be changed by a user"));
        assert!(d.stopped() && !exists(&d.target));

        let d = Device::new();
        let full = |_: &Path| Err(io::Error::other("the disk is full"));
        let e = run(&d.target, &d.work(), full, never, installer(&d, || {}, true)).await;
        assert!(e.expect_err("stopped").to_string().contains("the disk is full"));
        assert!(d.stopped() && !exists(&d.target));
    }

    #[test]
    fn the_work_area_goes_when_the_run_is_over() {
        let d = Device::new();
        let area = WorkArea(d.temp.clone());
        std::fs::create_dir_all(area.work_folder()).expect("mkdir");
        assert!(area.work_folder().starts_with(area.dir()));
        drop(area);
        assert!(!exists(&d.temp));
    }

    #[cfg(windows)]
    #[test]
    fn the_folder_is_closed_from_the_first_moment() {
        let d = Device::new();
        make_closed(&d.target).expect("made");
        let folder = platform::win::open_as_itself(&d.target).expect("open");
        let (_, rules) = platform::win::owner_and_dacl(&folder).expect("rules");
        // `P`: nothing comes from the folder above.
        let entries = |sddl: &str| sddl.split_once('(').map(|(_, rest)| rest.to_string());
        assert!(rules.starts_with("D:P"), "{rules}");
        assert_eq!(entries(&rules), entries(platform::win::dir_sddl(DirAcl::PublicRead)));
        // Never one that is there already, a link that leads nowhere included.
        assert_eq!(
            make_closed(&d.target).expect_err("taken").kind(),
            io::ErrorKind::AlreadyExists
        );
        // So that whoever runs the test may remove it.
        platform::win::set_folder_rules(&d.target, "D:P(A;OICI;FA;;;WD)").expect("rules");
    }

    /// The same steps in a real process, started with the command the agent uses for the real installer.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_real_process_is_followed_and_stopped() {
        use crate::proc::{self, CancelFlag, Ended};
        const SCRIPT: &str = r#"
            if (Test-Path $env:ChocolateyInstall) { exit 0 }
            New-Item -ItemType Directory -Path (Join-Path $env:TEMP 'chocolatey\chocoInstall') | Out-Null
            Start-Sleep -Milliseconds 1500
            New-Item -ItemType Directory -Force -Path $env:ChocolateyInstall | Out-Null
            Set-Content -LiteralPath (Join-Path $env:ChocolateyInstall 'choco.exe') -Value 'MZ'
        "#;
        async fn go(d: &Device, make: impl Fn(&Path) -> io::Result<()>) -> Result<io::Result<Ended>> {
            let script = d.root.join("stand-in.ps1");
            std::fs::write(&script, SCRIPT).expect("write");
            let path = std::env::var("PATH").unwrap_or_default();
            let command = crate::choco::installer_command(&script, path, &d.temp, &d.target);
            let cancel = CancelFlag::new();
            let mut quiet = |_: proc::Stream, _: &[u8]| {};
            let process = proc::run(command, Duration::from_secs(120), &cancel, &mut quiet);
            run(&d.target, &d.work(), make, passes, process).await
        }
        let (d, other) = (Device::new(), Device::new());
        let taken = |p: &Path| std::fs::create_dir(p).and_then(|()| std::fs::create_dir(p));
        let (installed, stopped) = tokio::join!(go(&d, |p| std::fs::create_dir(p)), go(&other, taken));
        assert!(matches!(installed, Ok(Ok(Ended::Exited(0)))), "{installed:?}");
        assert!(d.target.join("choco.exe").is_file());
        assert!(stopped.is_err(), "{stopped:?}");
        // Longer than it would have needed to go on.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(!other.target.join("choco.exe").exists(), "the installer went on");
    }
    /// The folder appears while the installer's process is only being started.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_real_process_is_stopped_while_it_starts() {
        use crate::proc::{self, CancelFlag};
        // The script stays where it is: ending the process must be enough.
        let command = |d: &Device| {
            let script = d.root.join("stand-in.ps1");
            std::fs::write(
                &script,
                "Set-Content -LiteralPath (Join-Path $env:TEMP 'went-on') -Value 'x'",
            )
            .expect("write");
            let path = std::env::var("PATH").unwrap_or_default();
            crate::choco::installer_command(&script, path, &d.temp, &d.target)
        };
        let (cancel, long) = (CancelFlag::new(), Duration::from_secs(120));
        let devices: Vec<Device> = (0..8).map(|_| Device::new()).collect();
        for d in &devices {
            let mut quiet = |_: proc::Stream, _: &[u8]| {};
            let process = proc::run(command(d), long, &cancel, &mut quiet);
            let appears = async {
                std::fs::create_dir(&d.target).expect("mkdir");
                std::future::pending::<()>().await;
            };
            let installer = async {
                tokio::select! {
                    biased;
                    _ = process => {}
                    () = appears => {}
                }
            };
            let result = run(&d.target, &d.work(), never, never, installer).await;
            assert!(result.is_err(), "stopped as soon as the folder is seen");
        }
        // One that nobody stops, started after them, shows how long they would need. Then as long again.
        let started = std::time::Instant::now();
        let free = Device::new();
        let mut quiet = |_: proc::Stream, _: &[u8]| {};
        proc::run(command(&free), long, &cancel, &mut quiet).await.expect("run");
        assert!(free.temp.join("went-on").exists(), "the stand-in works");
        tokio::time::sleep(started.elapsed() + Duration::from_secs(1)).await;
        let count = devices.iter().filter(|d| d.temp.join("went-on").exists()).count();
        assert_eq!(count, 0, "of 8 installers, so many went on");
    }
}
