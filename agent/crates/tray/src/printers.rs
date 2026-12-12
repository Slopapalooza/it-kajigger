//! The signed-in user's own printers, for the service (protocol section 7.1).
//!
//! A printer connection a user made for themselves (`\\printserver\printer`) lives in their profile, so the service,
//! running as SYSTEM, cannot see it. The tray runs as the user: it lists those connections and their queues, and
//! changes their jobs, with the user's own sign-in to the print server, which is what the user could do themselves.
//!
//! Only a printer this user's connection list names is ever opened, whatever name the request carries: opening
//! `\\host\printer` would make Windows connect to that host and sign in to it as the user.

use kajigger_common::spooler::{plausible_printer_name, Job, JobAction, JobExpect, PrinterEntry};
use kajigger_common::traylink::{
    AnswerStatus, JobsResult, ListResult, PrintersAnswer, PrintersOp, PrintersRequest, UserPrinter, MAX_USER_PRINTERS,
};
use serde_json::{json, Value};

/// The name of one of the user's printer connections, as Windows spells it; `None` for any other name.
pub fn connection_named(connections: &[PrinterEntry], name: &str) -> Option<String> {
    if !plausible_printer_name(name) {
        return None;
    }
    connections
        .iter()
        .map(|p| &p.name)
        .find(|n| n.eq_ignore_ascii_case(name))
        .cloned()
}

/// The list answer from the user's connections and default printer.
pub fn list_result(connections: Vec<PrinterEntry>, default: Option<String>) -> ListResult {
    ListResult {
        printers: connections
            .into_iter()
            .take(MAX_USER_PRINTERS)
            .map(|p| UserPrinter {
                name: p.name,
                server: p.server,
                status: p.status.into_iter().map(str::to_string).collect(),
                jobs: p.jobs,
                driver: p.driver,
                port: p.port,
                location: p.location,
                comment: p.comment,
            })
            .collect(),
        default,
    }
}

/// What a job change comes to, given the job as it is now: `None` means go ahead.
pub fn check_job(job_id: u32, current: Option<&Job>, expect: &JobExpect) -> Option<(AnswerStatus, Value)> {
    match current {
        None => Some((AnswerStatus::Stale, json!({ "id": job_id, "exists": false }))),
        Some(j) if !expect.matches(j) => Some((AnswerStatus::Stale, serde_json::to_value(j).unwrap_or(Value::Null))),
        Some(_) => None,
    }
}

/// Answers one request from the service.
#[cfg(windows)]
pub fn answer(req: PrintersRequest) -> PrintersAnswer {
    let id = req.id;
    match run(req.request) {
        Ok((status, result)) => PrintersAnswer {
            id,
            status,
            error: None,
            result,
        },
        Err(e) => PrintersAnswer::failed(id, e),
    }
}

#[cfg(windows)]
fn connections() -> Result<Vec<PrinterEntry>, String> {
    kajigger_common::spooler::enum_printers(kajigger_common::spooler::PRINTER_ENUM_CONNECTIONS)
}

#[cfg(windows)]
fn run(op: PrintersOp) -> Result<(AnswerStatus, Value), String> {
    use kajigger_common::spooler::{self, PRINTER_ACCESS_USE};
    let ok = |v: Value| Ok((AnswerStatus::Ok, v));
    match op {
        PrintersOp::List => {
            let list = list_result(connections()?, spooler::default_printer());
            ok(serde_json::to_value(list).map_err(|e| e.to_string())?)
        }
        PrintersOp::Jobs { printer } => {
            let name = connection_named(&connections()?, &printer)
                .ok_or_else(|| format!("{printer} is not one of this user's printer connections"))?;
            let p = spooler::open(&name, PRINTER_ACCESS_USE)?;
            let jobs = spooler::jobs(&p, &name)?;
            ok(serde_json::to_value(JobsResult { jobs }).map_err(|e| e.to_string())?)
        }
        PrintersOp::JobControl {
            printer,
            job_id,
            action,
            expect,
        } => {
            let name = connection_named(&connections()?, &printer)
                .ok_or_else(|| format!("{printer} is not one of this user's printer connections"))?;
            // The user's own rights: the owner of a job may change it, and anyone allowed to manage the printer's
            // documents may change any job on it.
            let p = spooler::open(&name, PRINTER_ACCESS_USE)?;
            let current = spooler::job(&p, job_id)?;
            if let Some(stale) = check_job(job_id, current.as_ref(), &expect) {
                return Ok(stale);
            }
            spooler::control_job(&p, job_id, action).map_err(|e| denied_hint(e, action))?;
            ok(json!({}))
        }
    }
}

/// Windows' "access is denied" for a job, with what it means here.
#[cfg(windows)]
fn denied_hint(e: String, action: JobAction) -> String {
    if e.contains("(os error 5)") {
        format!(
            "{e}. The user may only {} their own jobs on this printer unless the print server lets them manage its \
             documents",
            action.word()
        )
    } else {
        e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(name: &str) -> PrinterEntry {
        PrinterEntry {
            name: name.to_string(),
            server: r"\\print01".to_string(),
            status: vec!["ready"],
            jobs: 3,
            driver: "Driver".to_string(),
            port: "IP_10.0.0.5".to_string(),
            attributes: 0,
            share_name: "Front".to_string(),
            location: "Front desk".to_string(),
            comment: String::new(),
        }
    }

    fn job() -> Job {
        Job {
            id: 9,
            document: "Invoice.pdf".to_string(),
            owner: "jsmith".to_string(),
            pages: 1,
            pages_printed: 0,
            size: 10,
            submitted: Some("2026-12-12T10:00:00Z".to_string()),
            status: vec!["paused".to_string()],
            status_text: None,
            position: 1,
        }
    }

    #[test]
    fn only_the_users_own_connections_are_opened() {
        let list = vec![connection(r"\\print01\Front desk"), connection(r"\\print01\Lab")];
        assert_eq!(
            connection_named(&list, r"\\PRINT01\front desk").as_deref(),
            Some(r"\\print01\Front desk")
        );
        // A name the user has no connection to never reaches OpenPrinter, so no connection to that host is made.
        for name in [
            r"\\attacker.example\x",
            r"\\203.0.113.9\share",
            "Microsoft Print to PDF",
            r"\\print01\Front desk,Job 5",
            "",
        ] {
            assert_eq!(connection_named(&list, name), None, "{name:?}");
        }
    }

    #[test]
    fn the_list_carries_status_jobs_and_the_default() {
        let r = list_result(
            vec![connection(r"\\print01\Front desk")],
            Some(r"\\print01\Front desk".to_string()),
        );
        assert_eq!(r.printers.len(), 1);
        let p = &r.printers[0];
        assert_eq!(
            (p.name.as_str(), p.server.as_str(), p.jobs),
            (r"\\print01\Front desk", r"\\print01", 3)
        );
        assert_eq!(p.status, vec!["ready"]);
        assert_eq!(r.default.as_deref(), Some(r"\\print01\Front desk"));
        let many = (0..300).map(|i| connection(&format!(r"\\print01\P{i}"))).collect();
        assert_eq!(list_result(many, None).printers.len(), MAX_USER_PRINTERS);
    }

    #[test]
    fn a_job_that_moved_on_is_not_changed() {
        let saw = JobExpect {
            document: Some("Invoice.pdf".to_string()),
            submitted: Some("2026-12-12T10:00:00Z".to_string()),
        };
        assert_eq!(check_job(9, Some(&job()), &saw), None);
        let (status, actual) = check_job(9, None, &saw).expect("gone");
        assert_eq!(status, AnswerStatus::Stale);
        assert_eq!(actual, json!({ "id": 9, "exists": false }));
        let replaced = Job {
            document: "Letter.docx".to_string(),
            ..job()
        };
        let (status, actual) = check_job(9, Some(&replaced), &saw).expect("another job");
        assert_eq!(status, AnswerStatus::Stale);
        assert_eq!(actual["document"], "Letter.docx");
    }

    #[cfg(windows)]
    #[test]
    fn a_name_that_is_not_a_connection_is_refused_before_anything_opens_it() {
        let a = answer(PrintersRequest {
            id: 4,
            request: PrintersOp::Jobs {
                printer: r"\\attacker.example\x".to_string(),
            },
        });
        assert_eq!((a.id, a.status), (4, AnswerStatus::Failed));
        assert!(a
            .error
            .unwrap()
            .contains("is not one of this user's printer connections"));
        let a = answer(PrintersRequest {
            id: 5,
            request: PrintersOp::JobControl {
                printer: r"\\attacker.example\x".to_string(),
                job_id: 1,
                action: JobAction::Cancel,
                expect: JobExpect::default(),
            },
        });
        assert_eq!(a.status, AnswerStatus::Failed);
        let list = answer(PrintersRequest {
            id: 6,
            request: PrintersOp::List,
        });
        assert_eq!(list.status, AnswerStatus::Ok);
        let parsed: ListResult = serde_json::from_value(list.result).expect("a list");
        assert!(parsed.printers.iter().all(|p| p.name.starts_with(r"\\")));
    }
}
