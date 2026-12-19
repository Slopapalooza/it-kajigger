package updater

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"kajigger/internal/release"
)

// Runner runs a program. Tests replace it; the updater uses execRunner, which runs the Docker CLI.
type Runner interface {
	Run(ctx context.Context, env []string, stdin io.Reader, stdout io.Writer, name string, args ...string) error
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, env []string, stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = &stderr
	}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = "…" + msg[len(msg)-2000:]
		}
		if msg != "" {
			return fmt.Errorf("%s %s: %w: %s", name, firstArgs(args), err, msg)
		}
		return fmt.Errorf("%s %s: %w", name, firstArgs(args), err)
	}
	return nil
}

func firstArgs(args []string) string {
	// Enough to say which command failed, never a password (none is ever passed as an argument).
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(out) > 0 {
			continue
		}
		out = append(out, a)
		if len(out) == 4 {
			break
		}
	}
	return strings.Join(out, " ")
}

// docker wraps the Docker CLI for one Compose project.
type docker struct {
	run       Runner
	project   string // Compose project name
	deployDir string // the deployment folder inside the updater container (/deploy)
	hostDir   string // the same folder on the Docker host
	// projectDir is where Compose is pointed: the host path, made to lead to deployDir by linkHostDir, so relative
	// paths in the Compose files resolve to paths the Docker host knows. deployDir when that is not possible.
	projectDir string
	// files are the Compose files the project was started with, relative to the deployment folder (none = the
	// default docker-compose.yml), so an override file an administrator added keeps applying.
	files []string
	// securityOpt and socket are the updater container's own security options (an SELinux override's
	// label=disable, for example) and the host path of its Docker socket, for the helper that replaces it.
	securityOpt []string
	socket      string
	// dockerCfg is the temporary DOCKER_CONFIG while a registry login is active. The heartbeat runs docker
	// commands from another goroutine, so it is read and written under cfgMu.
	cfgMu     sync.Mutex
	dockerCfg string
}

func (d *docker) env() []string {
	env := []string{"KAJIGGER_HOST_DIR=" + d.hostDir}
	d.cfgMu.Lock()
	if d.dockerCfg != "" {
		env = append(env, "DOCKER_CONFIG="+d.dockerCfg)
	}
	d.cfgMu.Unlock()
	return env
}

// compose runs docker compose for the deployment's project.
func (d *docker) compose(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	dir := d.projectDir
	if dir == "" {
		dir = d.deployDir
	}
	base := []string{"compose", "-p", d.project, "--project-directory", dir}
	files := d.files
	if len(files) == 0 {
		files = []string{"docker-compose.yml"}
	}
	for _, f := range files {
		base = append(base, "-f", path.Join(filepath.ToSlash(dir), f))
	}
	return d.run.Run(ctx, d.env(), stdin, stdout, "docker", append(base, args...)...)
}

// dockerCmd runs a plain docker command.
func (d *docker) dockerCmd(ctx context.Context, stdout io.Writer, args ...string) error {
	return d.run.Run(ctx, d.env(), nil, stdout, "docker", args...)
}

// output runs a docker command and returns its trimmed output.
func (d *docker) output(ctx context.Context, args ...string) (string, error) {
	var b bytes.Buffer
	err := d.dockerCmd(ctx, &b, args...)
	return strings.TrimSpace(b.String()), err
}

// login signs in to a registry with a temporary Docker configuration that is removed by logout.
func (d *docker) login(ctx context.Context, registry, user, token string) error {
	dir, err := os.MkdirTemp("", "docker-config-")
	if err != nil {
		return err
	}
	d.cfgMu.Lock()
	d.dockerCfg = dir
	d.cfgMu.Unlock()
	err = d.run.Run(ctx, d.env(), strings.NewReader(token), nil, "docker", "login", registry, "-u", user, "--password-stdin")
	if err != nil {
		d.logout()
	}
	return err
}

func (d *docker) logout() {
	d.cfgMu.Lock()
	dir := d.dockerCfg
	d.dockerCfg = ""
	d.cfgMu.Unlock()
	if dir != "" {
		os.RemoveAll(dir)
	}
}

// containerState returns the status ("running", "restarting", "exited") and restart count of a service's
// container.
func (d *docker) containerState(ctx context.Context, service string) (string, int, error) {
	var b bytes.Buffer
	if err := d.compose(ctx, nil, &b, "ps", "-a", "-q", service); err != nil {
		return "", 0, err
	}
	id := strings.TrimSpace(strings.SplitN(b.String(), "\n", 2)[0])
	if id == "" {
		return "missing", 0, nil
	}
	out, err := d.output(ctx, "inspect", "-f", "{{.State.Status}} {{.RestartCount}}", id)
	if err != nil {
		return "", 0, err
	}
	var status string
	var restarts int
	fmt.Sscan(out, &status, &restarts)
	return status, restarts, nil
}

// self describes the updater's own container: its Compose project and where /deploy comes from on the host.
type self struct {
	Project string
	HostDir string
	Image   string
	Files   []string // Compose files of the project, relative to the deployment folder
	// SecurityOpt are the container's security options; Socket is where its Docker socket comes from on the host.
	SecurityOpt []string
	Socket      string
}

// dockerSocket is where the updater has the Docker socket.
const dockerSocket = "/var/run/docker.sock"

// inspectSelf reads the updater's own container. The container's host name is its id unless the Compose file
// sets one.
func inspectSelf(ctx context.Context, r Runner, deployDir string) (*self, error) {
	host, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := r.Run(ctx, nil, nil, &b, "docker", "inspect", host); err != nil {
		return nil, fmt.Errorf("cannot inspect the updater's own container (is the Docker socket mounted?): %w", err)
	}
	var list []struct {
		Config struct {
			Labels map[string]string
			Image  string
		}
		Mounts []struct {
			Source      string
			Destination string
		}
		HostConfig struct {
			SecurityOpt []string
		}
	}
	if err := json.Unmarshal(b.Bytes(), &list); err != nil || len(list) != 1 {
		return nil, errors.New("unexpected docker inspect output for the updater's container")
	}
	s := &self{Project: list[0].Config.Labels["com.docker.compose.project"], Image: list[0].Config.Image,
		SecurityOpt: list[0].HostConfig.SecurityOpt}
	for _, m := range list[0].Mounts {
		switch path.Clean(m.Destination) {
		case path.Clean(filepath.ToSlash(deployDir)):
			s.HostDir = m.Source
		case dockerSocket:
			s.Socket = m.Source
		}
	}
	if s.Project == "" {
		return nil, errors.New("the updater is not running as part of a Docker Compose project")
	}
	if s.HostDir == "" {
		return nil, fmt.Errorf("the deployment folder is not mounted at %s in the updater", deployDir)
	}
	// Compose records the files the project was started with (docker-compose.yml plus any override). Use the
	// same ones; they must be in the deployment folder, the only host folder the updater can read.
	for _, f := range strings.Split(list[0].Config.Labels["com.docker.compose.project.config_files"], ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		rel, ok := strings.CutPrefix(f, strings.TrimRight(s.HostDir, "/")+"/")
		if !ok || strings.Contains(rel, "..") {
			return nil, fmt.Errorf("the Compose file %s is outside the deployment folder %s, so the updater cannot use it", f, s.HostDir)
		}
		s.Files = append(s.Files, rel)
	}
	return s, nil
}

// linkHostDir makes the deployment folder reachable inside the updater under its path on the host (a symbolic
// link to deployDir), so Compose resolves relative paths, such as ./feed in an administrator's override file, to
// paths the Docker host knows. It returns the folder to point Compose at: the host path, or deployDir when the
// link cannot be made (then relative paths in Compose files resolve wrongly; ${KAJIGGER_HOST_DIR:-.} still works).
func linkHostDir(deployDir, hostDir string) string {
	if hostDir == "" || !path.IsAbs(hostDir) || path.Clean(hostDir) == path.Clean(deployDir) {
		return deployDir
	}
	if t, err := os.Readlink(hostDir); err == nil && path.Clean(t) == path.Clean(deployDir) {
		return hostDir
	}
	if _, err := os.Lstat(hostDir); err == nil {
		return deployDir // something else is there in the updater's own file system
	}
	if err := os.MkdirAll(path.Dir(hostDir), 0o755); err != nil {
		return deployDir
	}
	if err := os.Symlink(deployDir, hostDir); err != nil {
		return deployDir
	}
	return hostDir
}

// ---------------------------------------------------------------- .env

var envKeyRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`)

// readEnv returns the value of key in a .env file ("" when it is not set).
func readEnv(path, key string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	val := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m := envKeyRe.FindStringSubmatch(sc.Text()); m != nil && m[1] == key {
			val = strings.Trim(strings.TrimSpace(m[2]), `"'`)
		}
	}
	return val, sc.Err()
}

// setEnv sets key=value in a .env file, keeping every other line, its order, and the file's permissions. The file
// is replaced atomically, and flushed to disk before and after: .env holds the only copy of the master key, and a
// power loss right after an update must not leave it empty.
func setEnv(path, key, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("refusing a value with a line break for %s", key)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	found := false
	for i, l := range lines {
		if m := envKeyRe.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil && m[1] == key {
			if found {
				lines[i] = "# " + l + "  (replaced by the updater)"
				continue
			}
			lines[i] = key + "=" + value
			found = true
		}
	}
	if !found {
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}
		lines = append(lines, key+"="+value, "")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".env.updater-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(strings.Join(lines, "\n")); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	chownLike(tmp.Name(), st)
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	release.SyncDir(filepath.Dir(path))
	return nil
}

// writeFileSync writes a file and flushes it to disk.
func writeFileSync(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// imageVersion returns the tag of an image reference "repo:tag@sha256:…" ("" when there is none).
func imageVersion(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	slash := strings.LastIndex(ref, "/")
	if i := strings.LastIndex(ref, ":"); i > slash {
		return ref[i+1:]
	}
	return ""
}

// imageRepo returns the repository of an image reference "repo:tag@sha256:…", without the tag and digest.
func imageRepo(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// registryOf returns the registry host of an image reference ("docker.io" for Docker Hub names).
func registryOf(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		return "docker.io"
	}
	return first
}
