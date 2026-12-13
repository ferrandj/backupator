//! Scheduled backups. A job's schedule is a cron expression in the container's time zone (`TZ`).
//! When the container was stopped at the scheduled time, the missed backup runs once as soon as it is back.

use super::runner::{Runner, TaskKind};
use super::store::Store;
use anyhow::{Result, anyhow};
use chrono::{DateTime, Local, TimeZone};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

fn parse(expr: &str) -> Result<croner::Cron> {
    croner::Cron::from_str(expr.trim()).map_err(|e| anyhow!("invalid schedule {expr:?}: {e}"))
}

pub fn validate(expr: &str) -> Result<()> {
    let c = parse(expr)?;
    c.find_next_occurrence(&Local::now(), false).map_err(|e| anyhow!("schedule {expr:?} never happens: {e}"))?;
    Ok(())
}

/// Next time the schedule fires strictly after `after`.
pub fn next_after<Tz: TimeZone>(expr: &str, after: &DateTime<Tz>) -> Option<DateTime<Tz>> {
    parse(expr).ok()?.find_next_occurrence(after, false).ok()
}

/// Did the schedule fire in `(last_check, now]`?
pub fn due<Tz: TimeZone>(expr: &str, last_check: &DateTime<Tz>, now: &DateTime<Tz>) -> bool {
    matches!(next_after(expr, last_check), Some(n) if n <= *now)
}

/// Human readable description (shown in the UI next to the expression).
pub fn describe(expr: &str) -> String {
    parse(expr).map(|c| c.describe()).unwrap_or_default()
}

fn state_path(store: &Store) -> std::path::PathBuf {
    store.dir.join("schedule.json")
}

/// One pass of the scheduler: queue every job whose schedule fired since it was last looked at.
pub fn tick(store: &Store, runner: &Runner, now: DateTime<Local>) {
    let path = state_path(store);
    let mut last: BTreeMap<String, String> = std::fs::read(&path).ok().and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or_default();
    let settings = store.get();
    let mut changed = false;
    for job in settings.jobs.iter().filter(|j| j.enabled && !j.draft && !j.schedule.trim().is_empty()) {
        let since = last.get(&job.id).and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Local));
        match since {
            None => {
                // new schedule: starts counting from now (no immediate run)
                last.insert(job.id.clone(), now.to_rfc3339());
                changed = true;
            }
            Some(since) if due(&job.schedule, &since, &now) => {
                if since < now - chrono::Duration::minutes(2)
                    && next_after(&job.schedule, &since).map(|n| n < now - chrono::Duration::minutes(2)).unwrap_or(false)
                {
                    crate::log::info(&format!("\"{}\": the scheduled backup was missed while the app was stopped, running it now", job.name));
                }
                match runner.enqueue(&job.id, TaskKind::Backup, "schedule") {
                    Ok(_) => {}
                    Err(e) => crate::log::warn(&format!("scheduled backup \"{}\" not queued: {e:#}", job.name)),
                }
                last.insert(job.id.clone(), now.to_rfc3339());
                changed = true;
            }
            Some(_) => {}
        }
    }
    // forget removed jobs, and jobs being prepared (their schedule counts from when they are started)
    let ids: Vec<String> = settings.jobs.iter().filter(|j| !j.draft).map(|j| j.id.clone()).collect();
    let before = last.len();
    last.retain(|k, _| ids.contains(k));
    if changed || last.len() != before {
        let _ = crate::backend::local::write_atomic(&path, &serde_json::to_vec_pretty(&last).unwrap_or_default());
    }
}

pub fn spawn(store: Arc<Store>, runner: Arc<Runner>) {
    std::thread::Builder::new()
        .name("scheduler".into())
        .spawn(move || {
            loop {
                tick(&store, &runner, Local::now());
                std::thread::sleep(Duration::from_secs(20));
            }
        })
        .expect("scheduler thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn daily_schedule() {
        let e = "30 3 * * *";
        assert_eq!(next_after(e, &t("2026-12-07T01:00:00Z")).unwrap(), t("2026-12-07T03:30:00Z"));
        assert!(!due(e, &t("2026-12-07T01:00:00Z"), &t("2026-12-07T03:29:59Z")));
        assert!(due(e, &t("2026-12-07T01:00:00Z"), &t("2026-12-07T03:30:00Z")));
        // checked right after it fired: not due again the same day
        assert!(!due(e, &t("2026-12-07T03:30:10Z"), &t("2026-12-07T20:00:00Z")));
        // the app was stopped for three days: due (once)
        assert!(due(e, &t("2026-12-04T10:00:00Z"), &t("2026-12-07T09:00:00Z")));
    }

    #[test]
    fn weekly_and_hourly() {
        assert!(due("0 2 * * 1", &t("2026-12-06T12:00:00Z"), &t("2026-12-07T02:00:00Z")), "Monday 7 December 2026");
        assert!(!due("0 2 * * 1", &t("2026-12-07T03:00:00Z"), &t("2026-12-13T23:00:00Z")));
        assert!(due("0 */6 * * *", &t("2026-12-07T05:59:00Z"), &t("2026-12-07T06:00:30Z")));
    }

    #[test]
    fn validation() {
        validate("0 3 * * *").unwrap();
        validate("15 */4 * * 1-5").unwrap();
        assert!(validate("every night").is_err());
        assert!(validate("61 3 * * *").is_err());
        assert!(!describe("0 3 * * *").is_empty());
    }
}
