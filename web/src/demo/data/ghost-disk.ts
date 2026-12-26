// What fills the pretend computers' drives, for Ghost Shell's Disk space view: the Windows folder, programs, user
// profiles, temporary files, recycle bins, and what each kind of server keeps. ghost-shell.ts makes the disk and calls
// this once per device; what is there already stays as it is. A few kinds of large files (recordings, archives,
// backups) take the size that is left, so what a scan measures comes close to the used space of the volume.

import { devices, type DemoDevice } from "./base";
import { lobOf, seeded, sidOf, type Host } from "./ghost-host";
import type { Disk, Entry } from "./ghost-shell";

const MB = 1024 ** 2;
const GB = 1024 ** 3;
const DAY = 86400_000;
const HS = ["hidden", "system"];

/** The space an item takes up on the disk: whole clusters, less when it is compressed, none when only in the cloud. */
export const onDisk = (e: Entry) =>
  e.dir || e.link || e.cloud ? 0 : Math.ceil(((e.size ?? 0) * (e.attrs?.includes("compressed") ? 0.55 : 1)) / 4096) * 4096;

/** The space each drive's items take up, by drive letter. */
function spaceByDrive(disk: Disk) {
  const out = new Map<string, number>();
  for (const { path, entries } of disk.values()) {
    const drive = path[0]!.toUpperCase();
    out.set(drive, entries.reduce((n, e) => n + (e.twin ? 0 : onDisk(e)), out.get(drive) ?? 0));
  }
  return out;
}

const settled = new Map<number, Map<string, number>>();
/** Takes what changed on the disk since the last time into the free space of the device's drives. */
export function settleFree(d: DemoDevice, disk: Disk) {
  const now = spaceByDrive(disk);
  const last = settled.get(d.id);
  settled.set(d.id, now);
  for (const v of (last && d.metrics?.volumes) ?? []) {
    const drive = v.name[0]!.toUpperCase();
    v.free = Math.min(v.total, Math.max(0, v.free + (last!.get(drive) ?? 0) - (now.get(drive) ?? 0)));
  }
}

const DLLS = ("aclui,advapi32,appraiser,AppXDeploymentServer,bcryptprimitives,BingMaps,clbcatq,combase,comctl32,crypt32,d2d1,d3d10warp,d3d11,d3dcompiler_47,dbghelp,diagtrack,directml,dwmcore,DWrite,dxgi," +
  "edgehtml,esent,Family.Client,gdi32full,HologramWorld,hvax64,ieframe,imageres,InputService,jscript9,kernel32,KernelBase,mfcore,mrt100_app,mshtml,msi,msmpeg2vdec,mstscax,msxml6,ntdll,ole32,onnxruntime,propsys," +
  "rpcrt4,setupapi,shell32,sppsvc,srcore,themecpl,twinui,twinui.pcshell,user32,win32kfull,windows.storage,Windows.UI.Xaml,WindowsCodecs,winhttp,wmp,wuaueng,xpsservices").split(",");
const PARTS = "shell32,ie-htmlrendering,directx-warp10,mediafoundation,onecore-fonts,printing-xps,wmi-core,servicing-stack,xaml,twinui,search-indexer,netfx-clr,speech-onecore,defender-service,hyper-v-worker,edge-webview".split(",");

export function fillDisk(h: Host, disk: Disk) {
  const { d, code } = h;
  const r = seeded(d.id * 6151 + 3);
  const L = lobOf(code);
  const server = d.role === "server";
  const old = (days: number) => Date.now() - days * DAY;
  const hex = (n: number) => Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join("");
  const guid = () => `{${[8, 4, 4, 4, 12].map((n) => hex(n).toUpperCase()).join("-")}}`;
  const month = (i: number) => new Date(old(20 + i * 30.4)).toISOString().slice(0, 7);
  const day = (days: number) => new Date(old(days)).toISOString().slice(0, 10);

  /** The items of a folder, which is made when it is not there, with the folders above it. */
  const open = (path: string, attrs?: string[]): Entry[] => {
    const known = disk.get(path.toLowerCase());
    if (known) return known.entries;
    const cut = path.lastIndexOf("\\");
    const name = path.slice(cut + 1);
    const parent = open(cut === 2 ? path.slice(0, 3) : path.slice(0, cut));
    if (!parent.some((e) => e.name.toLowerCase() === name.toLowerCase())) parent.push({ name, dir: true, at: old(20 + r() * 300), ...(attrs ? { attrs } : {}) });
    const entries: Entry[] = [];
    disk.set(path.toLowerCase(), { path, entries });
    return entries;
  };
  const put = (path: string, name: string, size: number, days: number, more: Partial<Entry> = {}): Entry => {
    const e: Entry = { name, size: Math.round(size), at: old(days), ...more };
    open(path).push(e);
    return e;
  };
  /** `n` files of uneven sizes that come to about `total`, up to `days` old. */
  const many = (path: string, n: number, name: (i: number) => string, total: number, days: number, more: Partial<Entry> = {}) => {
    const parts = Array.from({ length: n }, () => 0.04 + r() ** 3);
    const sum = parts.reduce((a, b) => a + b, 0);
    parts.forEach((p, i) => put(path, name(i), (total * p) / sum, 0.2 + r() * days, more));
  };
  /** Files that share what is left of the drive, by weight. */
  const growing: { e: Entry; drive: string; weight: number }[] = [];
  const grow = (path: string, names: string[], weight: number, days: number | ((i: number) => number), more: Partial<Entry> = {}) =>
    names.forEach((name, i) => growing.push({ e: put(path, name, 0, typeof days === "number" ? 1 + r() * days : days(i), more), drive: path[0]!, weight: (weight / names.length) * (0.35 + r() * 1.3) }));
  const range = <T,>(n: number, of: (i: number) => T) => Array.from({ length: n }, (_, i) => of(i));

  // ---- Windows and programs
  const W = "C:\\Windows";
  many(`${W}\\System32`, DLLS.length, (i) => `${DLLS[i]}.dll`, 0.9 * GB, 40);
  many(`${W}\\SysWOW64`, 44, (i) => `${DLLS[i]}.dll`, 1.1 * GB, 40);
  for (const kind of ["display", "netadapter", "printqueue", "audio", "bluetooth", "chipset", "camera", "storage", "usbhub", "firmware"]) {
    many(`${W}\\System32\\DriverStore\\FileRepository\\${kind}.inf_amd64_${hex(16)}`, 4, (i) => `${kind}${["64.sys", ".inf", ".cat", "ui.dll"][i]}`, (kind === "display" ? 1.4 : 0.12) * GB, 300);
  }
  many(`${W}\\System32\\winevt\\Logs`, 14, (i) => ["Application", "Security", "System", "Setup", "Windows PowerShell", "Microsoft-Windows-TaskScheduler%4Operational", "Microsoft-Windows-Windows Defender%4Operational", "Microsoft-Windows-GroupPolicy%4Operational", "Microsoft-Windows-Bits-Client%4Operational", "Microsoft-Windows-SMBServer%4Operational", "Microsoft-Windows-Store%4Operational", "Microsoft-Windows-WMI-Activity%4Operational", "Microsoft-Windows-PowerShell%4Operational", "Microsoft-Windows-DNS-Client%4Operational"][i]! + ".evtx", 0.3 * GB, 2);
  for (let i = 0; i < 90; i++) {
    const part = PARTS[i % PARTS.length]!;
    many(`${W}\\WinSxS\\amd64_microsoft-windows-${part}_31bf3856ad364e35_10.0.${d.os_build}_none_${hex(16)}`, 2, (k) => `${part}${k ? ".resources" : ""}.dll`, (0.03 + r() ** 2 * 0.24) * GB, 300);
  }
  // These are the same files as in System32, which counts them.
  for (const name of DLLS.slice(0, 40)) put(`${W}\\WinSxS\\Shared`, `${name}.dll`, disk.get(`${W}\\System32`.toLowerCase())!.entries.find((e) => e.name === `${name}.dll`)!.size!, 40, { twin: true });
  open(`${W}\\Installer`, HS);
  many(`${W}\\Installer`, 38, (i) => `${hex(7)}.${i % 3 ? "msp" : "msi"}`, (2.2 + r() * 3) * GB, 700);
  for (const name of ["mscorlib", "System", "System.Core", "System.Data", "System.Management", "System.Web", "System.Windows.Forms", "System.Xml", "PresentationFramework", "WindowsBase"]) {
    many(`${W}\\assembly\\NativeImages_v4.0.30319_64\\${name}\\${hex(32)}`, 1, () => `${name}.ni.dll`, (0.04 + r() * 0.16) * GB, 60);
  }
  many(`${W}\\Microsoft.NET\\Framework64\\v4.0.30319`, 14, (i) => ["clr", "clrjit", "mscordacwks", "mscordbi", "mscorlib", "PresentationCore", "System", "System.Core", "System.Data", "System.Design", "System.Web", "System.Windows.Forms", "System.Xml", "webengine4"][i]! + ".dll", 0.35 * GB, 200);
  many(`${W}\\Fonts`, 36, (i) => `${["arial", "calibri", "cambria", "consola", "gulim", "malgun", "meiryo", "mingliub", "msgothic", "msjh", "msyh", "segoeui"][i % 12]}${["", "b", "i"][Math.floor(i / 12)]}.tt${i % 12 > 6 ? "c" : "f"}`, 0.38 * GB, 900);
  for (let i = 0; i < 5; i++) many(`${W}\\SoftwareDistribution\\Download\\${hex(32)}`, 3, (k) => `Windows10.0-KB50${70000 + Math.floor(r() * 9000)}-x64${["", "-express", "_metadata"][k]}.${["cab", "psf", "esd"][k]}`, (0.15 + r() * (server ? 0.3 : 1.1)) * GB, 25);
  put(`${W}\\SoftwareDistribution\\DataStore`, "DataStore.edb", 0.4 * GB, 0.3);
  many(`${W}\\Logs\\CBS`, 7, (i) => (i ? `CbsPersist_${day(i * 9).replace(/-/g, "")}041512.log` : "CBS.log"), 0.9 * GB, 60, { attrs: ["archive", "compressed"] });
  many(`${W}\\servicing\\LCU`, 3, (i) => `Package_for_RollupFix~31bf3856ad364e35~amd64~~${d.os_build}.${i + 1}.cab`, 1.3 * GB, 90);
  if (d.id % 4 === 1) put(W, "MEMORY.DMP", 1.1 * GB, 17);

  many("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\143.0.3650.80", 9, (i) => ["msedge.dll", "msedge.exe", "resources.pak", "icudtl.dat", "msedge_elf.dll", "mip_core.dll", "onnxruntime.dll", "vk_swiftshader.dll", "learning_tools.dll"][i]!, 0.7 * GB, 12);
  many("C:\\Program Files\\Common Files\\Microsoft Shared", 12, (i) => `mso${["", "20win32client", "30win32client", "40uiwin32client", "98win32client", "99lwin32client"][i % 6]}${i > 5 ? "x64" : ""}.dll`, 0.3 * GB, 60);
  for (let i = 0; i < 10; i++) many(`C:\\ProgramData\\Package Cache\\${guid()}`, 2, (k) => (k ? "cab1.cab" : "setup.msi"), (0.03 + r() * 0.22) * GB, 800);
  many("C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\Backup", 4, (i) => ["mpavbase.vdm", "mpavdlta.vdm", "mpasbase.vdm", "mpengine.dll"][i]!, 0.4 * GB, 3);
  put("C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows", "Windows.db", (0.3 + r() * 1.2) * GB, 0.02, { busy: true });
  if (!server) {
    many("C:\\Program Files\\Microsoft Office\\root\\Office16", 18, (i) => ["EXCEL.EXE", "WINWORD.EXE", "POWERPNT.EXE", "OUTLOOK.EXE", "ONENOTE.EXE", "MSACCESS.EXE", "MSPUB.EXE", "oart.dll", "chart.dll", "wwlib.dll", "xlsrv.dll", "ppcore.dll", "mso.dll", "GRAPH.EXE", "igx.dll", "olmapi32.dll", "msointl.dll", "acecore.dll"][i]!, 2.7 * GB, 30);
    open("C:\\Program Files\\WindowsApps", ["hidden"]);
    for (const app of ["Calculator", "Camera", "Notepad", "Paint", "Photos", "ScreenSketch", "StickyNotes", "Store", "Terminal", "VCLibs.140.00", "WebExperience", "WindowsMaps"]) {
      many(`C:\\Program Files\\WindowsApps\\Microsoft.${app}_${11 + Math.floor(r() * 80)}.${Math.floor(r() * 9000)}.0_x64__8wekyb3d8bbwe`, 2, (k) => (k ? "resources.pri" : `${app}.dll`), (0.02 + r() * 0.3) * GB, 90);
    }
  }
  if (disk.has(`c:\\program files\\${L.appTitle.toLowerCase()}`)) many(`C:\\Program Files\\${L.appTitle}\\bin`, 8, (i) => `${L.svc}.${["Core", "Data", "Forms", "Reports", "Sync", "Import", "Export", "Help"][i]}.dll`, 0.35 * GB, 200);

  // ---- temporary folders and recycle bins
  const temp = (path: string, n: number, total: number) => {
    const names = [() => `tmp${hex(4).toUpperCase()}.tmp`, () => `Setup Log ${day(r() * 90)}.txt`, () => `~DF${hex(16).toUpperCase()}.TMP`, () => `wct${hex(4).toUpperCase()}.tmp`, () => `MSI${hex(5)}.LOG`, () => `update-${hex(6)}.cab`];
    many(path, n, (i) => names[i % names.length]!(), total * 0.45, 95);
    // What installers unpacked and left behind; the last one is still at work.
    for (let i = 0; i < 6; i++) many(`${path}\\${guid()}`, 4, (k) => ["setup.exe", "data1.cab", "setup.inx", "layout.bin"][k]!, (total * 0.55) / 6, i === 5 ? 0.3 : 90);
    for (const e of disk.get(path.toLowerCase())!.entries) if (e.dir) e.at = Math.max(...disk.get(`${path}\\${e.name}`.toLowerCase())!.entries.map((x) => x.at!));
    put(path, `FXSAPIDebugLogFile_${hex(4)}.txt`, 12 * MB, 3, { busy: true });
    put(path, `aria-debug-${1000 + Math.floor(r() * 9000)}.log`, 3 * MB, 1.6, { busy: true });
  };
  temp(`${W}\\Temp`, 28, (0.5 + r() * 2.4) * GB);
  const bin = (drive: string, users: string[], total: number) => {
    const root = `${drive}\\$Recycle.Bin`;
    open(root, HS);
    for (const user of users) {
      const own = `${root}\\${sidOf(code, user)}`;
      open(own, HS);
      put(own, "desktop.ini", 129, 400, { attrs: [...HS, "archive"] });
      const kinds = ["zip", "mp4", "pdf", "iso", "docx", "", "pst", "xlsx"];
      kinds.forEach((ext, i) => {
        const id = hex(6).toUpperCase();
        const days = [0.4, 3, 9, 16, 24, 33, 47, 68][i]! * (0.8 + r() * 0.4);
        put(own, `$I${id}${ext && `.${ext}`}`, 148, days);
        const size = (total / users.length) * [0.16, 0.24, 0.004, 0.3, 0.001, 0.12, 0.17, 0.005][i]!;
        if (ext) put(own, `$R${id}.${ext}`, size, days + 30);
        else many(`${own}\\$R${id}`, 9, (k) => `Slide ${k + 1}.png`, size, 200);
      });
    }
  };

  // ---- the user profiles
  const user = h.user ?? "Administrator";
  const home = `C:\\Users\\${server ? "Administrator" : user}`;
  const local = `${home}\\AppData\\Local`;
  if (server) {
    put(`${home}\\Downloads`, "Windows_Server_x64_en-us.iso", 5.2 * GB, 410);
    temp(`${local}\\Temp`, 12, 0.6 * GB);
    // An administrator who has not signed in here for long.
    const admin = `C:\\Users\\administrator.${code}`;
    put(admin, "NTUSER.DAT", 1_572_864, 290, { attrs: ["hidden", "archive"] });
    open(`${admin}\\AppData`, ["hidden"]);
    grow(`${admin}\\Downloads`, ["Management tools.iso", "Old installers.zip"], 0.5, 300);
  } else {
    const other = devices.filter((x) => x.client_id === d.client_id && x.role === "workstation" && x.last_user !== d.last_user)[d.id % 3]?.last_user?.split("\\").pop();
    put(`${home}\\Downloads`, "Windows11_English_x64.iso", 5.8 * GB, 220);
    put(`${home}\\Downloads`, "Label printer driver (1).exe", 214 * MB, 140);
    put(`${home}\\Downloads`, "Label printer driver (2).exe", 214 * MB, 139);
    put(`${home}\\Downloads`, "Meeting add-in setup.msi", 88 * MB, 61);
    grow(`${home}\\Downloads`, ["Site survey photos.zip", "Shared drive export.zip", "Training videos (all modules).zip", "Phone backup.zip"], 1.3, 300);
    grow(`${home}\\Videos\\Recordings`, range(14, (i) => `Meeting ${day(6 + i * 13)}.mp4`), 2.6, (i) => 6 + i * 13);
    many(`${home}\\Pictures\\Camera Roll`, 90, (i) => `IMG_${4200 + i * 3}.jpg`, 0.5 * GB, 700);
    grow(`${home}\\Documents\\Archive`, range(7, (i) => `Projects ${2025 - i}.zip`), 1.7, 900);
    grow(`${home}\\Desktop\\Old laptop`, ["Documents.zip", "Pictures.zip", "Everything else.zip"], 1.1, 500);
    grow(`${local}\\Microsoft\\Outlook`, ["Mailbox.ost", "Archive 2024.pst", "Archive 2022.pst", "Archive 2019.pst"], 1.4, 30);
    if (d.device_type_detected === "laptop") grow(`${home}\\Documents\\Virtual machines`, ["Test lab.vhdx", "Old accounting.vhdx"], 1.6, 200);
    many(`${local}\\Microsoft\\Edge\\User Data\\Default\\Cache\\Cache_Data`, 60, () => `f_00${hex(4)}`, (0.4 + r()) * GB, 20);
    for (const app of ["Photos", "ScreenSketch", "Teams", "Terminal", "WebExperience"]) many(`${local}\\Packages\\Microsoft.${app}_8wekyb3d8bbwe\\LocalCache`, 3, (i) => ["cache.db", "index.bin", "media.dat"][i]!, (0.02 + r() * 0.3) * GB, 40);
    temp(`${local}\\Temp`, 36, (1.2 + r() * 4) * GB);
    // The folder Windows makes for a session.
    open(`${local}\\Temp\\1`);
    for (const [name, gb, days] of [["Product photos 2023.zip", 8.4, 700], ["Product photos 2024.zip", 9.1, 350], ["Marketing kit.zip", 3.2, 200], ["Board meeting recording.mp4", 1.9, 90]] as const) {
      put(`${home}\\Synced Files`, name, gb * GB, days, { cloud: true, attrs: ["archive", "cloud_only"] });
    }
    if (other && other !== user) {
      const theirs = `C:\\Users\\${other}`;
      put(theirs, "NTUSER.DAT", 2_883_584, 160, { attrs: ["hidden", "archive"] });
      grow(`${theirs}\\Documents`, ["Old computer.zip", "Scans.zip"], 0.7, 600);
      grow(`${theirs}\\Downloads`, ["Backup of phone.zip", "Setup files.zip"], 0.4, 500);
      open(`${theirs}\\AppData`, ["hidden"]);
      temp(`${theirs}\\AppData\\Local\\Temp`, 14, (0.3 + r()) * GB);
    }
    // What is left of a profile that Windows no longer knows, on some of them.
    if (d.id % 2 === 0) {
      open("C:\\Users\\intern.old\\AppData", ["hidden"]);
      grow("C:\\Users\\intern.old\\Documents", ["Scans 2022.zip", "Desktop copy.zip"], 0.3, 1100);
    }
    bin("C:", other && other !== user ? [user, other] : [user], (2 + r() * 9) * GB);
    // What an upgrade of Windows left, on some of them.
    if (d.id % 3 === 0) {
      many("C:\\Windows.old\\Windows\\WinSxS", 24, (i) => `${PARTS[i % PARTS.length]}-${i}.dll`, 6 * GB, 500);
      many("C:\\Windows.old\\Windows\\System32", 20, (i) => `${DLLS[i]}.dll`, 3.4 * GB, 500);
      many("C:\\Windows.old\\Program Files", 6, (i) => `Program ${i + 1}.dll`, 2.1 * GB, 500);
    }
  }
  open("C:\\").push({ name: "System Volume Information", dir: true, at: old(1), attrs: HS, denied: true });

  // ---- what each kind of server keeps
  if (server) bin("C:", ["administrator"], 1.6 * GB);
  if (d.hostname.includes("DC")) {
    grow("C:\\Backup\\System state", range(5, (i) => `System state ${day(1 + i * 7)}.vhdx`), 3, (i) => 1 + i * 7);
    grow(`${W}\\System32\\LogFiles\\DNS`, range(8, (i) => `dns-${day(i * 6)}.log`), 0.6, (i) => i * 6);
  }
  if (d.hostname.includes("FS")) {
    for (let i = 0; i < 18; i++) {
      const own = `C:\\Shares\\Clients\\${["Aspen", "Birch", "Cedar", "Elm", "Hickory", "Juniper", "Laurel", "Maple", "Oak", "Pine", "Poplar", "Redwood", "Rowan", "Spruce", "Sycamore", "Walnut", "Willow", "Yew"][i]} account`;
      grow(own, [2023, 2024, 2025, 2026].map((y) => `Working files ${y}.zip`), 0.14 + r() ** 2 * 0.7, 700);
      many(own, 6, (k) => ["Agreement.pdf", "Contacts.xlsx", "Invoices.pdf", "Notes.docx", "Overview.pptx", "Photos.zip"][k]!, 60 * MB, 600);
    }
    grow("C:\\Shares\\Public\\Installers", range(7, (i) => `Software ${String.fromCharCode(65 + i)} setup.iso`), 0.4, 900);
    grow("C:\\Shares\\Public\\Videos", range(10, (i) => `Town hall ${month(i * 3)}.mp4`), 0.7, (i) => 20 + i * 91);
    grow("C:\\Shares\\Public\\Old projects", range(9, (i) => `Projects ${2020 - i}.zip`), 1.1, 2000);
    grow("C:\\Old backups", range(4, (i) => `${code}-FS01 ${month(i + 8)}.vhdx`), 1.5, (i) => 263 + i * 30);
  }
  if (d.hostname.includes("APP")) {
    const data = `C:\\ProgramData\\${L.svc}`;
    grow(`${data}\\Data`, [`${L.svc}.mdf`, `${L.svc}_archive.ndf`], 3, 0.1, { busy: true });
    grow(`${data}\\Data`, [`${L.svc}_log.ldf`], 0.8, 0.1, { busy: true });
    grow(`${data}\\Backups`, range(14, (i) => `${L.svc} ${day(1 + i)}.bak`), 4, (i) => 1 + i);
    many(`${data}\\Logs`, 30, (i) => `${L.svc}-${day(i)}.log`, 2 * GB, 1, { attrs: ["archive", "compressed"] });
  }
  for (const v of d.metrics?.volumes ?? []) {
    if (v.name === "C:") continue;
    if (v.label === "Backup") {
      for (const s of ["DC01", "FS01", "APP01"]) grow(`${v.name}\\Archive\\${code}-${s}`, range(12, (i) => `${code}-${s} ${month(i)}.vhdx`), s === "FS01" ? 6 : 1.4, (i) => 20 + i * 30.4);
    } else {
      for (let y = 2026; y > 2020; y--) grow(`${v.name}\\Archive\\Studies ${y}`, range(12, (i) => `Studies ${y}-${String(i + 1).padStart(2, "0")}.zip`), 0.6 + (y - 2020) * 0.3, 400);
    }
    bin(v.name, ["administrator"], 6 * GB);
    open(`${v.name}\\`).push({ name: "System Volume Information", dir: true, at: old(1), attrs: HS, denied: true });
  }

  // ---- the rest of the used space
  const space = spaceByDrive(disk);
  for (const v of d.metrics?.volumes ?? []) {
    const mine = growing.filter((g) => g.drive === v.name[0]);
    const rest = (v.total - v.free) * (0.915 + r() * 0.045) - (space.get(v.name[0]!) ?? 0);
    const sum = mine.reduce((n, g) => n + g.weight, 0);
    for (const g of mine) g.e.size = Math.round(Math.max(20 * MB, (rest * g.weight) / sum) + r() * 90_000);
  }
  settleFree(d, disk);
}
