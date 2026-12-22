-- What a job's reader should know besides its output: custom fields a script ran without, because the device's agent
-- does not pass them on or could not accept them. Kept apart from the output, which script checks are judged by.
alter table jobs add column note text;
