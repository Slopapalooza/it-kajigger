package serverhealth

import (
	"fmt"
	"sort"
	"strings"
)

// evaluate turns the figures into checks, problems first. avg holds the average CPU use over the last five minutes
// (nil while there is not enough history).
func evaluate(rep *report, avg averages) []check {
	var out []check
	add := func(key, status, title, detail string) {
		out = append(out, check{Key: key, Status: status, Title: title, Detail: detail})
	}
	hostWord := "Memory"
	cpuWord := "CPU"
	if rep.Server.Container {
		hostWord, cpuWord = "Docker host memory", "Docker host CPU"
	}

	// Disks.
	for _, d := range rep.Disks {
		name := diskName(d.Roles)
		key := "disk:" + strings.Join(d.Roles, "+")
		if d.Error != "" {
			add(key, statusWarning, "Could not measure the "+lowerFirst(name), d.Error)
			continue
		}
		detail := fmt.Sprintf("%s free of %s (%.0f%% used).", fmtSize(d.Available), fmtSize(d.Total), d.UsedPercent)
		switch d.Status {
		case statusCritical:
			if contains(d.Roles, "data") {
				detail += " Below 2 GB free, file library uploads are refused."
			}
			add(key, statusCritical, name+" is nearly full", detail)
		case statusWarning:
			add(key, statusWarning, name+" is getting full", detail)
		default:
			add(key, statusOK, name, detail)
		}
	}
	if rep.UpdateBackupNeed != nil {
		for _, d := range rep.Disks {
			if contains(d.Roles, "data") && d.Error == "" && d.Available < *rep.UpdateBackupNeed {
				add("update-backup", statusWarning, "Not enough free space for an update's backup",
					fmt.Sprintf("An update first backs up the database and the data folder: about %s, and %s is free. Backups go to the Compose folder on the Docker host, usually this same disk.",
						fmtSize(*rep.UpdateBackupNeed), fmtSize(d.Available)))
			}
		}
	}

	// Memory.
	if h := rep.Host; h.MemoryPercent != nil {
		detail := fmt.Sprintf("%s available of %s (%.0f%% used).", fmtSize(h.MemoryAvailable), fmtSize(h.MemoryTotal), *h.MemoryPercent)
		switch {
		case *h.MemoryPercent >= memCritPercent:
			add("memory", statusCritical, hostWord+" is nearly used up", detail)
		case *h.MemoryPercent >= memWarnPercent:
			add("memory", statusWarning, hostWord+" is running low", detail)
		default:
			add("memory", statusOK, hostWord, detail)
		}
	}
	if c := rep.Container; c != nil && c.MemoryPercent != nil {
		detail := fmt.Sprintf("%s used of its %s limit (%.0f%%). At the limit, Docker stops the server.", fmtSize(c.MemoryUsed), fmtSize(*c.MemoryLimit), *c.MemoryPercent)
		switch {
		case *c.MemoryPercent >= memCritPercent:
			add("container-memory", statusCritical, "The server's container is at its memory limit", detail)
		case *c.MemoryPercent >= memWarnPercent:
			add("container-memory", statusWarning, "The server's container is near its memory limit", detail)
		default:
			add("container-memory", statusOK, "Container memory", detail)
		}
	}

	// CPU: only a sustained load counts; a busy minute is normal.
	if avg.cpu != nil {
		detail := fmt.Sprintf("%.0f%% on average over the last 5 minutes.", *avg.cpu)
		if *avg.cpu >= cpuWarnPercent {
			add("cpu", statusWarning, cpuWord+" has been busy for 5 minutes", detail)
		} else {
			add("cpu", statusOK, cpuWord, detail)
		}
	}
	if c := rep.Container; c != nil && c.CPULimit != nil && avg.containerCPU != nil && *avg.containerCPU >= cpuWarnPercent {
		add("container-cpu", statusWarning, "The server's container is using its whole CPU limit",
			fmt.Sprintf("%.0f%% of its %s CPU limit on average over the last 5 minutes. Docker slows the server down at the limit.", *avg.containerCPU, trimFloat(*c.CPULimit)))
	}

	// Database.
	db := rep.Database
	switch {
	case db.Error != "":
		add("database", statusCritical, "The database did not answer", db.Error)
	default:
		detail := ""
		if db.PingMS != nil {
			detail = fmt.Sprintf("Answers in %s ms.", trimFloat(*db.PingMS))
		}
		status, title := statusOK, "Database"
		if db.Connections != nil && db.MaxConnections != nil && *db.MaxConnections > 0 {
			p := float64(*db.Connections) * 100 / float64(*db.MaxConnections)
			detail += fmt.Sprintf(" %d of %d connections in use.", *db.Connections, *db.MaxConnections)
			if p >= connCritPercent {
				status, title = statusCritical, "Database connections are used up"
			} else if p >= connWarnPercent {
				status, title = statusWarning, "Database connections are nearly used up"
			}
		}
		if status == statusOK && db.PingMS != nil && *db.PingMS >= float64(slowPing.Milliseconds()) {
			status, title = statusWarning, "The database is slow to answer"
		}
		add("database", status, title, strings.TrimSpace(detail))
	}

	if !rep.Server.Workers {
		add("workers", statusWarning, "Background work is off on this server",
			"KAJIGGER_WORKERS=off: schedules, alerts, patching, and other background jobs do not run in this server.")
	}

	// Problems first, the worst first; the order of the rest stays as above.
	rank := map[string]int{statusCritical: 0, statusWarning: 1, statusOK: 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Status] < rank[out[j].Status] })
	return out
}

func worst(cs []check) string {
	s := statusOK
	for _, c := range cs {
		if c.Status == statusCritical {
			return statusCritical
		}
		if c.Status == statusWarning {
			s = statusWarning
		}
	}
	return s
}

// diskName names a disk by what is on it: "Data folder disk", "Disk with the data folder and database".
func diskName(roles []string) string {
	names := map[string]string{"data": "data folder", "update": "update folder", "database": "database"}
	var parts []string
	for _, r := range roles {
		parts = append(parts, names[r])
	}
	if len(parts) == 1 {
		return strings.ToUpper(parts[0][:1]) + parts[0][1:] + " disk"
	}
	return "Disk with the " + strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func percent(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

// fmtSize formats a size the way the page does (1024-based, one decimal).
func fmtSize(n uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v := float64(n)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func trimFloat(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	return strings.TrimSuffix(s, ".0")
}
