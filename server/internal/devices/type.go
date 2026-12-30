// Package devices holds what several modules know about the devices table.
package devices

// laptopModels finds laptops by their model name, for devices whose agent reports no chassis (agents before 0.1.37) or
// could not tell: MacBook, EliteBook, ProBook, ZBook, ThinkBook, Surface Laptop, and the like. Lenovo reports a machine
// type instead of a name, so its laptops wait for the agent's chassis (or a technician's choice).
const laptopModels = `(laptop|notebook|book|thinkpad|latitude|surface (pro|go)|yoga|ideapad|xps 1[3-7])`

// DetectedTypeSQL is what the device d looks like, for its icon: a virtual machine, a server (by its role), a laptop or
// tablet (by the chassis its agent reports, a laptop else by its model's name), or a desktop.
const DetectedTypeSQL = `(case when d.is_virtual then 'vm' when d.role = 'server' then 'server' when d.chassis in ('laptop', 'tablet') then d.chassis
	when coalesce(d.chassis, 'other') = 'other' and coalesce(d.model, '') ~* '` + laptopModels + `' then 'laptop' else 'desktop' end)`

// TypeSQL is the type a device shows: a technician's choice (type_override), else the detected one.
const TypeSQL = `coalesce(d.type_override, ` + DetectedTypeSQL + `)`

// KnownTypeSQL is TypeSQL once it is more than a guess, else null: a new device's agent has not reported its chassis yet.
const KnownTypeSQL = `(case when d.type_override is not null or d.chassis is not null then ` + TypeSQL + ` end)`

// JSONNumber is a number in a jsonb object as float8, or null when it is missing or not a number. jsonb holds numbers that
// float8 refuses, so one far too large or too close to zero is brought within bounds first.
func JSONNumber(object, key string) string {
	return "(case when jsonb_typeof(" + object + "->'" + key + "') = 'number' then round(least(greatest((" + object + "->>'" + key + "')::numeric, -1e30), 1e30), 20)::float8 end)"
}

// MonitoredVolumesSQL lists the volumes in the last heartbeat of the device d as rows v(value) (use it after "cross join
// lateral"), without the ones a technician took out of monitoring (device_volume_exclusions).
const MonitoredVolumesSQL = `(select v.value from jsonb_array_elements(case when jsonb_typeof(d.metrics->'volumes') = 'array' then d.metrics->'volumes' else '[]' end) v
	where jsonb_typeof(v.value) = 'object' and not exists (select 1 from device_volume_exclusions x where x.device_id = d.id
		and lower(x.volume) = lower(coalesce(nullif(rtrim(btrim(v.value->>'name'), '\/'), ''), btrim(v.value->>'name')))))`
