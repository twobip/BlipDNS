// Command blipd is the fast DNS + DoH resolver with per-client filtering.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/certgen"
	"github.com/twobip/BlipDNS/internal/config"
	"github.com/twobip/BlipDNS/internal/control"
	"github.com/twobip/BlipDNS/internal/dnsserver"
	"github.com/twobip/BlipDNS/internal/filter"
	"github.com/twobip/BlipDNS/internal/ha"
	"github.com/twobip/BlipDNS/internal/update"
)

// version is the blipd release version, stamped at build time from the repo's
// VERSION file: -ldflags "-X main.version=$(cat VERSION)". It defaults to
// "0.0.0" for local, unstamped builds.
var version = "0.0.0"

// reportedVersion exposes the release version to the management API,
// with the build commit appended (e.g. "blipd/0.7.0+47cf192").
func reportedVersion() string {
	return "blipd/" + control.WithCommit(version)
}

// checkBootConfig replays every boot-time validation that can fail startup:
// explicit TLS material, listener address syntax, and the full dnsserver.New
// build (upstream specs, proxy/ACL parsing, open-recursion rule). New binds
// nothing and pool construction is parse-only, so this is side-effect-free:
// no ports, no file writes, no fetches. Warnings New logs (empty-ACL
// defaulting, plain-HTTP notices) print here too, so the operator sees what
// boot will do.
func checkBootConfig(cfg *config.Config, store *filter.Store) error {
	if cfg.DoHTLS && cfg.CertFile != "" && cfg.KeyFile != "" {
		if _, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile); err != nil {
			return fmt.Errorf("load tls cert/key: %w", err)
		}
	}
	for _, a := range []string{cfg.DNSAddr, cfg.DoHAddr, cfg.DoHHTTPAddr, cfg.AdminAddr} {
		if a == "" {
			continue
		}
		if _, err := net.ResolveTCPAddr("tcp", a); err != nil {
			return fmt.Errorf("bad listen address %q: %w", a, err)
		}
	}
	_, err := dnsserver.New(dnsserver.Config{
		DNSAddr:           cfg.DNSAddr,
		DoHAddr:           cfg.DoHAddr,
		CertFile:          cfg.CertFile,
		KeyFile:           cfg.KeyFile,
		DoHTLS:            cfg.DoHTLS,
		DoHHTTPAddr:       cfg.DoHHTTPAddr,
		RateLimitQPS:      cfg.RateLimitQPS,
		RateLimitBurst:    cfg.RateLimitBurst,
		DNSSEC:            cfg.DNSSEC,
		Upstream:          cfg.Upstream,
		UpstreamServers:   cfg.UpstreamServers,
		UpstreamRoutes:    cfg.UpstreamRoutes,
		UpstreamBootstrap: cfg.UpstreamBootstrap,
		CacheCap:          cfg.CacheCap,
		CacheSize:         cfg.CacheSize,
		Store:             store,
		Version:           reportedVersion(),
		Blocklist:         blocklist.New(),
		TrustedProxies:    cfg.TrustedProxies,
		AllowedNetworks:   cfg.AllowedNetworks,
		OpenRecursion:     cfg.OpenRecursion,
		RecordsCacheFile:  cfg.RecordsCacheFile,
	})
	return err
}

// runUpdateSubcommand execs the installed updater script with stdio attached
// and exits with its status. The daemon is not started.
func runUpdateSubcommand(channel string) {
	if !control.ValidUpdateChannel(channel) {
		fmt.Fprintln(os.Stderr, "blipd update: channel must be stable or dev")
		os.Exit(2)
	}
	cmd := exec.Command(update.ScriptPath, channel)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "blipd update:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// blocklistSources merges the legacy single URL with the new plural list.
func blocklistSources(cfg *config.Config) []string {
	if len(cfg.BlocklistURLs) > 0 {
		return cfg.BlocklistURLs
	}
	if cfg.BlocklistURL != "" {
		return []string{cfg.BlocklistURL}
	}
	return nil
}

func main() {
	// Manual recovery subcommand, handled before flags: exec the installed
	// updater script in the foreground (same script the management API
	// triggers) so a crashed blipd can still be updated from the node
	// itself. `blipd update [stable|dev]`, default stable.
	if len(os.Args) > 1 && os.Args[1] == "update" {
		channel := string(control.ChannelStable)
		if len(os.Args) > 2 {
			channel = os.Args[2]
		}
		runUpdateSubcommand(channel)
	}
	cfgPath := flag.String("config", "", "path to YAML config")
	showVersion := flag.Bool("version", false, "print the release version and exit")
	checkConfig := flag.Bool("check-config", false, "validate the config file (policies, upstreams, ACL, TLS material, listen addresses) without binding ports or starting; exit 0 when boot would succeed")
	// H1: management-API TLS. The config struct has no admin_tls fields, so
	// flags are the surface: when both are set the management API serves
	// HTTPS (bearer tokens protected); otherwise plain HTTP with the existing
	// WarnPlainHTTP notice for non-loopback binds. The controller dials
	// https:// instance URLs with the system roots (control.NewClient): a
	// self-signed management cert must be installed into the system trust or
	// the controller poll fails — for isolated/LAN use prefer plain HTTP on
	// a trusted network or the local Unix socket. control.NewClientWithTLS /
	// SetTLSConfig remain available for custom roots.
	adminTLSCert := flag.String("admin-tls-cert", "", "path to TLS certificate for the management API (enables HTTPS with -admin-tls-key)")
	adminTLSKey := flag.String("admin-tls-key", "", "path to TLS key for the management API")
	flag.Parse()

	// Finding 9: downgrade guards need a trustworthy local version, so
	// --version prints the bare stamped release (e.g. "0.7.0").
	if *showVersion {
		fmt.Println(version)
		return
	}

	// Tee process logs into an in-memory tail for GET /api/v1/logs.
	// stderr still receives everything, so the journal is unaffected.
	logRing := control.NewLogRing(0)
	log.SetOutput(io.MultiWriter(os.Stderr, logRing))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("blipd: %v", err)
	}
	config.WarnConfigPerms("blipd", *cfgPath)
	adminTLS := *adminTLSCert != "" || *adminTLSKey != ""
	if *adminTLSCert != "" != (*adminTLSKey != "") {
		log.Fatalf("blipd: -admin-tls-cert and -admin-tls-key must be set together")
	}
	if adminTLS {
		if _, err := os.Stat(*adminTLSCert); err != nil {
			log.Fatalf("blipd: admin-tls-cert: %v", err)
		}
		if _, err := os.Stat(*adminTLSKey); err != nil {
			log.Fatalf("blipd: admin-tls-key: %v", err)
		}
		log.Printf("blipd: management API TLS enabled (https)")
	} else {
		config.WarnPlainHTTP("blipd", "management API", cfg.AdminAddr, "bearer tokens")
	}

	store := filter.NewStore(cfg.Default)
	for _, p := range cfg.Policies {
		if err := store.SetPolicy(p); err != nil {
			log.Fatalf("blipd: policy %q: %v", p.ID, err)
		}
	}

	// Config self-check: replay every boot-time validation without side
	// effects (no binds, no file writes, no fetches) so a typo is caught
	// here instead of as a restart loop.
	if *checkConfig {
		if err := checkBootConfig(cfg, store); err != nil {
			fmt.Fprintln(os.Stderr, "blipd: config INVALID:", err)
			os.Exit(1)
		}
		fmt.Println("blipd: config OK")
		return
	}

	bl := blocklist.New()
	// Restore the last persisted list into RAM first, so a restart blocks
	// immediately; the sources (if any) overwrite it with fresh data.
	if cfg.BlocklistCacheFile != "" {
		if cached, err := blocklist.LoadCache(cfg.BlocklistCacheFile); err != nil {
			log.Printf("blipd: blocklist cache: %v", err)
		} else if cached != nil && cached.Count() > 0 {
			bl = cached
			log.Printf("blipd: restored %d blocklist domains from cache", cached.Count())
		}
	}
	if urls := blocklistSources(cfg); len(urls) > 0 {
		load := func(ctx context.Context) error {
			res, err := bl.LoadFromURLs(ctx, urls, nil)
			if err != nil {
				return err
			}
			log.Printf("blipd: blocklist loaded (%d domains)", res.Domains)
			if cfg.BlocklistCacheFile != "" {
				_ = bl.SaveCache(cfg.BlocklistCacheFile)
			}
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := load(ctx); err != nil {
			log.Printf("blipd: blocklist load: %v (continuing without blocklist)", err)
		} else if cfg.BlocklistUpdateHours > 0 {
			// A controller push replaces this list. Stop refreshing once the
			// checksum differs from what we loaded last, or the ticker would
			// silently overwrite the fleet list and make blipc warn about an
			// "external writer" that is this very daemon.
			loaded := bl.Checksum()
			go func() {
				ticker := time.NewTicker(time.Duration(cfg.BlocklistUpdateHours) * time.Hour)
				defer ticker.Stop()
				for range ticker.C {
					if bl.Checksum() != loaded {
						log.Printf("blipd: blocklist is managed by the controller; local refresh stopped")
						return
					}
					log.Printf("blipd: refreshing blocklist from %d sources", len(urls))
					if err := load(context.Background()); err != nil {
						log.Printf("blipd: blocklist refresh: %v", err)
						continue
					}
					loaded = bl.Checksum()
				}
			}()
		}
	}

	// The global blocklist uses the default policy's block action so operators
	// can choose 0.0.0.0 (zero) instead of NXDOMAIN for blocked domains.
	blockAction := filter.DefaultAction
	if cfg.Default != nil && cfg.Default.BlockAction != "" {
		blockAction = cfg.Default.BlockAction
	}

	// The HA manager owns only the local keepalived configuration and is
	// reachable through the authenticated management API. It is built before
	// the TLS material so a VIP restored from disk is in the certificate SANs
	// from the first handshake, and it notifies the server when the config
	// changes so a VIP set later needs no restart.
	haMgr := ha.NewManagerWithState("", cfg.StateFile)

	// Materialise the TLS material for DoH. When doh_tls is enabled and no
	// explicit cert/key files are given, blipd generates a self-signed cert
	// (persisted under tls_dir so the fingerprint is stable across restarts).
	dohSANs := func() []string {
		// The HA VIP is served by whichever node is master, so both nodes must
		// carry it in the certificate: one node holds it only at failover.
		return append(append([]string{}, cfg.DoHSANs...), haMgr.VirtualIP())
	}
	var tlsCert *tls.Certificate
	if cfg.DoHTLS {
		if cfg.CertFile != "" && cfg.KeyFile != "" {
			pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
			if err != nil {
				log.Fatalf("blipd: load tls cert/key: %v", err)
			}
			tlsCert = &pair
		} else {
			certPath := filepath.Join(cfg.TLSDir, "doh-cert.pem")
			keyPath := filepath.Join(cfg.TLSDir, "doh-key.pem")
			// A persisted pair is reused only while it still covers the names
			// this node serves (own addresses, hostname, cfg.DoHSANs, the HA
			// VIP), so a cert that predates an address change regenerates here.
			certPEM, keyPEM, persisted, err := certgen.EnsureFiles(certPath, keyPath, dohSANs()...)
			if err != nil {
				log.Printf("blipd: self-signed DoH cert: %v (serving with in-memory cert this session)", err)
			} else if !persisted {
				log.Printf("blipd: TLS cert dir %s not writable; DoH cert is in-memory only", cfg.TLSDir)
			}
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				log.Fatalf("blipd: build self-signed cert: %v", err)
			}
			tlsCert = &pair
			if persisted {
				log.Printf("blipd: DoH serving HTTPS with certificate %s", certPath)
			}
		}
	}

	srv, err := dnsserver.New(dnsserver.Config{
		DNSAddr:           cfg.DNSAddr,
		DoHAddr:           cfg.DoHAddr,
		CertFile:          cfg.CertFile,
		KeyFile:           cfg.KeyFile,
		DoHTLS:            cfg.DoHTLS,
		DoHHTTPAddr:       cfg.DoHHTTPAddr,
		RateLimitQPS:      cfg.RateLimitQPS,
		RateLimitBurst:    cfg.RateLimitBurst,
		DNSSEC:            cfg.DNSSEC,
		TLSCert:           tlsCert,
		Upstream:          cfg.Upstream,
		UpstreamServers:   cfg.UpstreamServers,
		UpstreamRoutes:    cfg.UpstreamRoutes,
		UpstreamBootstrap: cfg.UpstreamBootstrap,
		CacheCap:          cfg.CacheCap,
		CacheSize:         cfg.CacheSize,
		Store:             store,
		Version:           reportedVersion(),
		Blocklist:         bl,
		BlockAction:       blockAction,
		TrustedProxies:    cfg.TrustedProxies,
		AllowedNetworks:   cfg.AllowedNetworks,
		OpenRecursion:     cfg.OpenRecursion,
		RecordsCacheFile:  cfg.RecordsCacheFile,
	})
	if err != nil {
		log.Fatalf("blipd: %v", err)
	}

	srv.SetBlockLogger(func(client, domain string) {
		log.Printf("[block] %s -> %s", client, domain)
	})
	// Opt-in slow-query diagnostic (blipd.yaml slow_query_ms; 0 = off).
	srv.SetSlowQueryThreshold(time.Duration(cfg.SlowQueryMS) * time.Millisecond)
	srv.ControlServer().SetHAController(haMgr)
	srv.ControlServer().SetLogRing(logRing)
	// A VIP arriving from the controller must reach the certificate without a
	// restart: re-derive the pair (all SANs, including the VIP) and swap it in.
	if cfg.DoHTLS && cfg.CertFile == "" && cfg.KeyFile == "" {
		certPath := filepath.Join(cfg.TLSDir, "doh-cert.pem")
		keyPath := filepath.Join(cfg.TLSDir, "doh-key.pem")
		haMgr.SetCertRefresher(func() {
			pair, err := certgen.EnsurePair(certPath, keyPath, dohSANs()...)
			if err != nil {
				log.Printf("blipd: refresh DoH cert: %v", err)
				return
			}
			srv.SetTLSCert(pair)
			log.Printf("blipd: DoH certificate refreshed (vip %q)", haMgr.VirtualIP())
		})
	}
	upMgr := update.NewManager()
	srv.ControlServer().SetUpdateController(upMgr)
	haMgr.SetUpdateController(upMgr)

	// Admin / management API. The servers are hoisted so SIGTERM shuts them
	// down gracefully instead of abandoning in-flight uploads (e.g. blocklist).
	var adminSrv, localSrv *http.Server
	// A static admin_token has no claim-code step, so the management API never
	// learns which controller may drive it: adoptedBy stays empty and every
	// peer that can reach the listener and knows the token has full control.
	// Two distinct risks, gated differently: a cleartext listener also puts the
	// token on the wire (hard stop unless acknowledged), while a TLS listener
	// only leaves the API unpinned — inherent to static tokens, so warn and
	// serve. Refusing a TLS listener would take a working fleet offline for
	// what is a documented trust-model property, not a vulnerability.
	adminTLSServing := adminTLS || (cfg.DoHTLS && tlsCert != nil)
	if cfg.AdminToken != "" || cfg.StateFile != "" {
		srv.SetMgmtToken(cfg.AdminToken)
		srv.ControlServer().ConfigureAdoption(cfg.StateFile, cfg.InstanceID)
	}
	// ConfigureAdoption has read the state file: only a genuinely pending
	// claim needs the cleartext gate. An already-adopted node with no static
	// token must keep serving its existing controller after an upgrade.
	claimPending := cfg.AdminToken == "" && srv.ControlServer().CurrentClaimCode() != ""
	plan := planAdminListener(cfg.AdminAddr, cfg.AdminToken != "", claimPending, adminTLSServing, cfg.AdminAllowUnpinnedRemote)
	if plan.Warn != "" {
		log.Printf("blipd: WARNING %s", plan.Warn)
	}
	if cfg.AdminToken != "" || cfg.StateFile != "" {
		// M9: expose the one-time claim code box-locally via the 0600 file.
		// Stdout printing is TTY-only: under systemd stdout is the journal
		// (StandardOutput=journal), so printing the secret there would defeat
		// the "not in journal" guarantee. The control server never logs the
		// code value; operators read the file box-locally.
		if code := srv.ControlServer().CurrentClaimCode(); code != "" {
			// Bake the bundle URL once: scheme mirrors the management
			// listener below, host prefers the configured admin host when
			// remotely reachable, else the first LAN address (a wrong guess
			// is corrected in the controller's Advanced section).
			mgmtScheme := "http"
			if adminTLS || (cfg.DoHTLS && tlsCert != nil) {
				mgmtScheme = "https"
			}
			if host, port, err := net.SplitHostPort(cfg.AdminAddr); err == nil {
				var addrs []net.Addr
				if ifs, ierr := net.Interfaces(); ierr == nil {
					for _, iface := range ifs {
						if a, aerr := iface.Addrs(); aerr == nil {
							addrs = append(addrs, a...)
						}
					}
				}
				srv.ControlServer().SetAdoptBundleURL(mgmtScheme + "://" + net.JoinHostPort(pickBundleHost(host, addrs), port))
			}
			if err := srv.ControlServer().WriteAdoptCodeFile(srv.ControlServer().AdoptCodePath()); err != nil {
				log.Printf("blipd: adopt-code file: %v", err)
			} else {
				log.Printf("blipd: adoption code generated (written to %s 0600)", srv.ControlServer().AdoptCodePath())
			}
			if isTerminal() {
				// One pasteable line beats three fields: print the bundle
				// (id + URL + code), falling back to the bare code.
				if b := srv.ControlServer().AdoptBundleString(); b != "" {
					fmt.Printf("blipd: ADOPT BUNDLE (one-time, keep private): %s\n", b)
				} else {
					fmt.Printf("blipd: ADOPTION CODE (one-time, keep private): %s\n", code)
				}
			}
		}
		if cfg.BlocklistCacheFile != "" {
			srv.ControlServer().SetBlocklistCache(cfg.BlocklistCacheFile)
		}
		adminSrv = &http.Server{
			Addr:    cfg.AdminAddr,
			Handler: adoptAudit(srv.ControlServer(), srv.ControlServer().Handler()),
			// The controller ships the blocklist over this API as a single
			// multi-tens-of-MB JSON body (it caps at 2 GiB server-side).
			// A 30s Read/WriteTimeout cuts such an upload off on any link
			// slower than ~3 MB/s, which makes the controller retry the
			// whole list every poll and burn bandwidth/CPU forever. Use a
			// generous deadline (matching the controller's 10-minute
			// SetBlocklist client) and keep a short header timeout for
			// slowloris protection.
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       10 * time.Minute,
			WriteTimeout:      10 * time.Minute,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		go func() {
			if !plan.Serve {
				log.Printf("blipd: ERROR %s", plan.Err)
				return
			}
			if adminTLS {
				pair, err := tls.LoadX509KeyPair(*adminTLSCert, *adminTLSKey)
				if err != nil {
					log.Printf("blipd: admin server: load TLS pair: %v", err)
					return
				}
				adminSrv.TLSConfig = dnsserver.TLSConfigFor(&pair)
				log.Printf("blipd: management API on https://%s (TLS)", cfg.AdminAddr)
				if err := adminSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
					log.Printf("blipd: admin server: %v", err)
				}
				return
			}
			// No explicit admin TLS flags: reuse the DoH certificate so the
			// management API is HTTPS by default. Explicit flags above win.
			if cfg.DoHTLS && tlsCert != nil {
				adminSrv.TLSConfig = srv.ManagementTLSConfig()
				log.Printf("blipd: management API on https://%s (DoH certificate)", cfg.AdminAddr)
				if err := adminSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
					log.Printf("blipd: admin server: %v", err)
				}
				return
			}
			log.Printf("blipd: management API on http://%s", cfg.AdminAddr)
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("blipd: admin server: %v", err)
			}
		}()
	}

	// Local admin socket: passwordless management for privileged local users
	// (Pi-hole model). The socket file's permissions (0600, blipd user) are
	// the auth boundary, so no bearer token is required. Best-effort: a
	// failure here never stops DNS or the TCP management API.
	// M10: LocalHandler must ONLY serve this Unix socket — never TCP. The
	// MustBeUnixListener guard aborts instead of exposing unauthenticated
	// admin to the network if the listener ever stops being a unix socket.
	if cfg.AdminSocket != "" {
		if ln, err := listenLocalSocket(cfg.AdminSocket); err != nil {
			log.Printf("blipd: local admin socket: %v (continuing without it)", err)
		} else {
			if err := control.MustBeUnixListener(ln); err != nil {
				log.Printf("blipd: local admin socket: %v (continuing without it)", err)
				_ = ln.Close()
				_ = os.Remove(cfg.AdminSocket)
			} else {
				defer ln.Close()
				defer os.Remove(cfg.AdminSocket)
				localSrv = &http.Server{
					Handler:           srv.ControlServer().LocalHandler(),
					ReadHeaderTimeout: 10 * time.Second,
					ReadTimeout:       10 * time.Minute,
					WriteTimeout:      10 * time.Minute,
					IdleTimeout:       60 * time.Second,
					MaxHeaderBytes:    1 << 20,
				}
				go func() {
					log.Printf("blipd: local admin socket on %s (no token required; file permissions apply)", cfg.AdminSocket)
					if err := localSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
						log.Printf("blipd: local admin socket: %v", err)
					}
				}()
			}
		}
	}

	if len(cfg.UpstreamServers) > 0 {
		log.Printf("blipd: upstream pool = %d servers, %d routes", len(cfg.UpstreamServers), len(cfg.UpstreamRoutes))
	} else {
		log.Printf("blipd: DNS on %s, DoH on %s (%s), upstream=%s", cfg.DNSAddr, cfg.DoHAddr, dohScheme(cfg), cfg.Upstream)
	}
	if cfg.DoHHTTPAddr != "" {
		log.Printf("blipd: also accepting plain-HTTP DoH on %s", cfg.DoHHTTPAddr)
	}

	go func() {
		if err := srv.Start(); err != nil {
			log.Fatalf("blipd: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("blipd: shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	if adminSrv != nil {
		_ = adminSrv.Shutdown(shutCtx)
	}
	if localSrv != nil {
		_ = localSrv.Shutdown(shutCtx)
	}
	srv.Shutdown()
}

// statusRecorder captures the response status for audit logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// adoptAudit wraps the management handler with claim-code audit logging (M9).
// Every POST to /api/v1/adopt or /api/v1/adopt/reset is logged with the peer
// and outcome (adopted / rejected / rate-limited / reset) — never the code
// value. It also keeps the 0600 adopt-code file in sync: removed on successful
// adoption, rewritten after a reset that mints a fresh code (idempotent with
// handleAdoptReset's own rewrite, which covers the Unix-socket path that
// never passes through here).
func adoptAudit(cs *control.Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || (r.URL.Path != "/api/v1/adopt" && r.URL.Path != "/api/v1/adopt/reset") {
			next.ServeHTTP(w, r)
			return
		}
		wasAdopted := cs.IsAdopted()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		peer := r.RemoteAddr
		switch r.URL.Path {
		case "/api/v1/adopt":
			switch {
			case rec.status == http.StatusTooManyRequests:
				log.Printf("blipd: adopt rejected (rate-limited) from %s status=%d", peer, rec.status)
			case !wasAdopted && cs.IsAdopted():
				control.ClearAdoptCodeFile(cs.AdoptCodePath())
				log.Printf("blipd: adopt succeeded from %s (claim code consumed, file removed)", peer)
			case wasAdopted:
				log.Printf("blipd: adopt probe from %s (already adopted) status=%d", peer, rec.status)
			default:
				log.Printf("blipd: adopt rejected (invalid code) from %s status=%d", peer, rec.status)
			}
		case "/api/v1/adopt/reset":
			if rec.status < 400 {
				if code := cs.CurrentClaimCode(); code != "" {
					if err := cs.WriteAdoptCodeFile(cs.AdoptCodePath()); err != nil {
						log.Printf("blipd: adopt reset from %s: cannot rewrite code file: %v", peer, err)
					} else {
						log.Printf("blipd: adopt reset from %s: new code generated (file %s 0600)", peer, cs.AdoptCodePath())
					}
				} else {
					log.Printf("blipd: adopt reset from %s status=%d", peer, rec.status)
				}
			} else {
				log.Printf("blipd: adopt reset rejected from %s status=%d", peer, rec.status)
			}
		}
	})
}

func dohScheme(cfg *config.Config) string {
	if cfg.DoHTLS {
		return "https"
	}
	return "http"
}

// adminListenIsLoopback reports whether addr binds only the loopback
// interface. An empty host (":8444") or a wildcard address binds every
// interface and is NOT loopback, so it must not take the permissive path.
func adminListenIsLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// adminListenPlan is the startup decision for the management listener when the
// token is statically configured (and therefore can never be pinned to a
// controller). Serve is false only for the genuinely dangerous case.
type adminListenPlan struct {
	Serve bool
	Warn  string // non-empty: log at WARNING and keep serving
	Err   string // non-empty: log at ERROR and do not open the listener
}

// planAdminListener decides whether a credentialed management listener (a
// static admin_token or a pending claim-code bootstrap) may open on addr. The
// two failure modes are not equivalent:
//
//   - cleartext on a non-loopback address: the bearer token itself is
//     readable off the wire, so anyone sniffing the segment has full control.
//     Refused unless the operator acknowledged it with
//     admin_allow_unpinned_remote: true.
//   - TLS on a non-loopback address: the token is protected in transit. The
//     API is still unpinned, but that is inherent to a static token (there is
//     no claim-code step at which a controller could be learned), so it is a
//     trust-model property to warn about, not a reason to refuse service and
//     take a fleet offline on upgrade.
//
// Loopback is always served: the box is the boundary.
func planAdminListener(addr string, staticToken, claimPending, tlsServing, allowUnpinnedRemote bool) adminListenPlan {
	if (!staticToken && !claimPending) || adminListenIsLoopback(addr) {
		return adminListenPlan{Serve: true}
	}
	if tlsServing {
		if claimPending {
			// The claim-code handshake pins the first controller; TLS keeps
			// the one-time code and token off the wire.
			return adminListenPlan{Serve: true}
		}
		return adminListenPlan{
			Serve: true,
			Warn:  fmt.Sprintf("management API on %q uses a static admin_token and is UNPINNED: the API is TLS-protected, but any peer that can reach it and knows the token has full control and no controller pinning applies. Bind admin_addr to 127.0.0.1 and adopt with a claim code if you want pinning.", addr),
		}
	}
	if allowUnpinnedRemote {
		return adminListenPlan{
			Serve: true,
			Warn:  fmt.Sprintf("management API on %q is CLEARTEXT and UNPINNED with a management credential (admin_allow_unpinned_remote: true): the bearer token or adoption code is readable on the network path and any peer that knows it has full control. Terminate TLS in front of it.", addr),
		}
	}
	return adminListenPlan{
		Serve: false,
		Err:   fmt.Sprintf("not starting the management API: admin_addr %q is not loopback while the management API has a static token or pending adoption code and the listener has no TLS, so the credential would cross the network in cleartext and any host that reads it has full control. Bind admin_addr to 127.0.0.1 (the default) and adopt with a claim code, enable TLS, or set admin_allow_unpinned_remote: true to accept the risk. DNS and DoH keep serving.", addr),
	}
}

// pickBundleHost chooses the management host baked into the adopt bundle:
// the configured admin host when it is remotely reachable, else the first
// non-loopback, non-link-local IPv4 interface address. Pure (addrs injected)
// so the selection is unit-testable; a wrong guess is corrected in the
// controller's Advanced section.
func pickBundleHost(adminHost string, addrs []net.Addr) string {
	if h := strings.TrimSpace(adminHost); h != "" && h != "localhost" {
		if ip := net.ParseIP(h); ip == nil || (!ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()) {
			return h
		}
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.To4() == nil {
			continue
		}
		return ip.String()
	}
	if h := strings.TrimSpace(adminHost); h != "" {
		return h
	}
	return "127.0.0.1"
}

// isTerminal reports whether stdout is an interactive terminal. Under systemd
// (StandardOutput=journal) stdout is a socket/pipe to the journal, so secrets
// must never be printed there — the 0600 adopt-code file is the retrieval path.
func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// listenLocalSocket binds the local admin Unix socket. A stale socket file
// from an unclean shutdown is removed first, but only after verifying no live
// blipd is behind it (a successful dial means another instance owns it, and
// stealing it would hijack local admin). The socket is chmodded 0600 so only
// the blipd user (and root) can use it without a token.
func listenLocalSocket(path string) (net.Listener, error) {
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socket %s is already served by another blipd", path)
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create socket dir: %w", err)
		}
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	return ln, nil
}
