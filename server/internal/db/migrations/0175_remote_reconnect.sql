-- Remote sessions that reconnect by themselves (rmm/remote_reconnect.go): the device stays armed with the session's
-- password while it is connected (rearmed_at: when it was last armed again), and a session that lost its connection
-- may take a new one until reconnect_until.
alter table remote_sessions add column if not exists rearmed_at timestamptz;
alter table remote_sessions add column if not exists reconnect_until timestamptz;
