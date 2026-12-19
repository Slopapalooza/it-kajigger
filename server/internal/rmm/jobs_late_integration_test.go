//go:build integration

package rmm

import (
	"context"
	"testing"
)

// TestRMMReviewLateJobOutput: the output of a `running` update that comes within a minute after the job's final
// update is appended without changing the status, with its KJ-FIELD values masked; later, or for a job the server
// gave up waiting for, it is dropped as before (review D3-04).
func TestRMMReviewLateJobOutput(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID, recentID, oldID, lostID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'latejob-'||$2, 'x', 'LATEJOB-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	insert := func(status, finishedAgo, jobErr string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, status, started_at, finished_at, timeout_seconds, output, error)
			values($1, 'script', 'Late output', $2, now() - interval '5 minutes', now() - $3::interval, 60, 'first ', nullif($4, '')) returning id`,
			deviceID, status, finishedAgo, jobErr).Scan(&id))
		return id
	}
	recentID = insert("success", "10 seconds", "")
	oldID = insert("failed", "5 minutes", "")
	lostID = insert("timeout", "10 seconds", jobLostError)
	c := &agentConn{deviceID: deviceID, approved: true, send: make(chan []byte, 8), done: make(chan struct{})}
	for _, id := range []int64{recentID, oldID, lostID} {
		mustDo(t, m.onJobUpdate(ctx, c, []byte(`{"job_id":`+itoa64(id)+`,"status":"running","output":"last\nKJ-FIELD token=s3cr3t-value\n"}`)))
	}
	read := func(id int64) (string, string) {
		var status, output string
		mustDo(t, a.DB.QueryRow(ctx, `select status, output from jobs where id = $1`, id).Scan(&status, &output))
		return status, output
	}
	if st, out := read(recentID); st != "success" || out != "first last\nKJ-FIELD token=********\n" {
		t.Errorf("recent final: %s %q", st, out)
	}
	if st, out := read(oldID); st != "failed" || out != "first " {
		t.Errorf("final a while ago: %s %q", st, out)
	}
	if st, out := read(lostID); st != "timeout" || out != "first " {
		t.Errorf("job the server gave up on: %s %q", st, out)
	}
}
