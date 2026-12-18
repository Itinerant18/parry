package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/config"
	"github.com/Itinerant18/parry/internal/core"
	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/tui"
)

// firstRun is true until the user picks a provider: no config file and no
// explicit provider, endpoint or model flag or PARRY_* variable. A vendor key
// in the environment does not count. Parry never switches to a cloud API on
// its own, so that user still defaults to local Ollama and needs the welcome.
func firstRun(path string, flags map[string]bool, getenv func(string) string) bool {
	if path != "" || flags["provider"] || flags["api-base"] || flags["model"] {
		return false
	}
	for _, k := range []string{"PARRY_PROVIDER", "PARRY_API_BASE", "PARRY_MODEL"} {
		if getenv(k) != "" {
			return false
		}
	}
	return true
}

// detectedKey names the first preset vendor key variable that is set, so the
// welcome can point to it. Its value is never read here.
func detectedKey(getenv func(string) string) string {
	for _, p := range llm.Presets() {
		if p.KeyEnv != "" && getenv(p.KeyEnv) != "" {
			return p.KeyEnv
		}
	}
	return ""
}

func initCommand(localOnly bool) int {
	s := session{localOnly: localOnly, tty: tui.Interactive(), scanner: bufio.NewScanner(os.Stdin)}
	if err := s.setupProvider(); err != nil {
		fmt.Fprintln(os.Stderr, "Setup stopped.", tui.Sanitize(err.Error()))
		return exitUsage
	}
	return exitOK
}

func (s *session) setupProvider() error {
	conf, err := config.LoadUser()
	if err != nil {
		return err
	}
	u := conf.User
	local := s.localOnly || u.LocalOnly
	presets := llm.Presets()
	fmt.Println(tui.Bold("Choose a provider") + "  Small and free-tier models work well for shell commands.")
	for i, p := range presets {
		label := p.Model
		if p.Provider == "gemini" {
			label += " · free tier"
		}
		fmt.Printf("  %d  %-20s %s\n", i+1, p.Name, label)
	}
	fmt.Println("  0  Shell & safety guard only (No AI)")
	if local {
		fmt.Println("Local-only mode allows only 9 or 0.")
	}
	for {
		choice, err := s.readLine("Provider [0-9] (q cancels) › ", false)
		if err != nil {
			return err
		}
		choice = strings.TrimSpace(choice)
		if strings.EqualFold(choice, "q") || choice == "" {
			return tui.ErrCanceled
		}
		n, err := strconv.Atoi(choice)
		if err != nil || len(choice) != 1 || n < 0 || n > len(presets) {
			fmt.Println("Choose a number from 0 through 9.")
			continue
		}
		if n == 0 {
			u.Provider, u.Model, u.APIBase, u.APIKeyEnv = "none", "", "", ""
			return s.saveProvider(u, "", nil)
		}
		p := presets[n-1]
		if local && p.KeyEnv != "" {
			fmt.Println("Cloud providers are disabled by --local-only or local_only. Choose 9 or 0.")
			continue
		}
		u.Provider, u.Model, u.APIBase, u.APIKeyEnv = p.Provider, p.Model, p.BaseURL, p.KeyEnv
		return s.connectPreset(p, u, local)
	}
}

// The only URL the opener receives is a compile-time signup URL. Neither
// repository settings nor text entered at a prompt can supply a target.
func openSignup(url string) error {
	name, args := "xdg-open", []string{url}
	if runtime.GOOS == "windows" {
		name, args = "cmd.exe", []string{"/d", "/c", "start", url}
	} else if runtime.GOOS == "darwin" {
		name = "open"
	} else if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		if path, err := exec.LookPath("cmd.exe"); err == nil {
			name, args = path, []string{"/d", "/c", "start", url}
		}
	}
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func signupLink(url string, tty bool) string {
	if tty {
		return "\x1b]8;;" + url + "\x1b\\" + url + "\x1b]8;;\x1b\\"
	}
	return url
}

// Never call the main prompt or its fallback from here. A terminal where
// raw input failed may echo secrets. Pipes share the session's scanner so
// buffered answers are consumed here, outside the REPL and its history.
func (s *session) readKey(p llm.Preset) (string, error) {
	fmt.Println("Get a key at", signupLink(p.Signup, s.tty))
	if s.tty {
		fmt.Println("[o] Open signup page in browser")
	} else if tui.InputTerminal() {
		return "", errors.New("cannot mask input here. Run parry init in an interactive terminal")
	}
	exported := ""
	for _, name := range []string{"PARRY_API_KEY", p.KeyEnv} {
		if os.Getenv(name) != "" {
			exported = name
			break
		}
	}
	if exported != "" {
		fmt.Printf("%s is set and takes precedence. Press Enter to use it at %s.\n", exported, p.BaseURL)
	} else {
		fmt.Printf("Enter uses %s or your saved key. A pasted key is saved privately after the test.\n", p.KeyEnv)
	}
	for {
		const prompt = "API key (masked) › "
		var key string
		if s.tty {
			value, err := tui.ReadSecret(prompt)
			if err != nil {
				return "", err
			}
			key = value
		} else {
			fmt.Print(prompt)
			if !s.scanner.Scan() {
				return "", io.EOF
			}
			key = s.scanner.Text()
		}
		key = strings.TrimSpace(key)
		if s.tty && strings.EqualFold(key, "o") {
			if err := openSignup(p.Signup); err != nil {
				fmt.Println("Could not start a browser. Use the link above.")
			}
			continue
		}
		if key != "" && exported != "" {
			fmt.Println("Pasted key discarded. Press Enter to use the exported key or cancel and unset it.")
			continue
		}
		return key, nil
	}
}

func (s *session) connectPreset(p llm.Preset, u config.User, local bool) error {
	var key string
	ask := p.KeyEnv != ""
	for {
		if ask {
			var err error
			key, err = s.readKey(p)
			if err != nil {
				return err
			}
		}
		// Test the chosen endpoint, never a stale --api-base or PARRY_API_BASE.
		cfg := llm.Config{Provider: p.Provider, Model: p.Model, BaseURL: p.BaseURL, APIKeyEnv: p.KeyEnv, APIKey: key, LocalOnly: local}
		client, err := core.Connect(cfg)
		if err == nil {
			start := time.Now()
			err = s.waitFor("Testing "+p.Name+" with one sample request…", func(ctx context.Context) error {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				// No real cwd, tools, history, shell path or terminal output.
				env := llm.PlatformContext()
				env.SessionMode = "PLAN"
				if runtime.GOOS != "windows" {
					env.Shell = ""
				}
				_, err := client.PlanCommand(ctx, "show current directory", env)
				return err // never display or execute the proposal
			})
			if err == nil {
				fmt.Printf("✓ Connected to %s (%s) in %d ms\n", p.Name, p.Model, time.Since(start).Milliseconds())
				return s.saveProvider(u, key, client)
			}
		}
		if errors.Is(err, context.Canceled) {
			return err
		}
		fmt.Println(tui.Warn("Connection failed."), connectionHint(err))
		options := "[r] Retry"
		if p.KeyEnv != "" {
			options += "  [k] Re-enter key"
		}
		reply, err := s.readLine(options+"  [Enter] Cancel › ", false)
		if err != nil {
			return err
		}
		reply = strings.ToLower(strings.TrimSpace(reply))
		ask = reply == "k" && p.KeyEnv != ""
		if reply != "r" && !ask {
			return tui.ErrCanceled
		}
	}
}

func connectionHint(err error) string {
	msg := tui.Sanitize(err.Error())
	// Setup gives its own next step; keep only "provider HTTP code".
	if base, _, ok := strings.Cut(msg, ": "); ok && strings.Contains(base, " HTTP ") {
		msg = base
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "No answer within 10 seconds. Check connectivity and retry."
	case strings.Contains(msg, "HTTP 401"), strings.Contains(msg, "HTTP 403"):
		return msg + ". Check your API key and model access."
	case strings.Contains(msg, "HTTP 429"):
		return msg + ". Check your quota or retry later."
	case strings.Contains(msg, "HTTP 400"), strings.Contains(msg, "HTTP 404"):
		return msg + ". Check model availability and structured output support."
	}
	return msg
}

func (s *session) saveProvider(u config.User, key string, client llm.Connector) error {
	if err := config.SaveSetup(u, key); err != nil {
		return err
	}
	s.client, s.model, s.welcome = client, u.Model, false
	if client == nil {
		fmt.Println("AI is off. Shell commands, safety checks and ?? work offline.")
	}
	fmt.Println("Saved", tui.Sanitize(config.UserPath()))
	if os.Getenv("PARRY_PROVIDER") != "" || os.Getenv("PARRY_API_BASE") != "" || os.Getenv("PARRY_MODEL") != "" {
		fmt.Println("PARRY_PROVIDER, PARRY_API_BASE and PARRY_MODEL overrides still apply on the next launch.")
	}
	return nil
}
