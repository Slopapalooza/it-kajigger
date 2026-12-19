-- How new clients approve new devices (review B-01). A deployment ID is enough to enroll a device, and under automatic
-- approval that device is trusted at once (policy, jobs with their secrets, library files). A fresh install starts new
-- clients on manual approval; an install that already has clients keeps automatic, as before, and its administrators
-- can change it (Administration, What's new 0.1.24). Existing clients keep their own setting either way.
insert into settings(key, value)
values ('client_defaults', jsonb_build_object('device_approval',
    case when exists (select 1 from clients) then 'automatic' else 'manual' end))
on conflict (key) do nothing;
