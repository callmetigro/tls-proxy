package main

import (
"bufio"
    "encoding/binary"
    "fmt"
    "io"
    "log"
    "net"
    "net/http"
    "net/url"
    "os"
    "strings"
    "time"
    "flag"

    "github.com/prometheus/client_golang/prometheus"
    "github.com/prometheus/client_golang/prometheus/promauto"
    "github.com/prometheus/client_golang/prometheus/promhttp"
)

// App version (set via -ldflags "-X main.version=1.0.0")
var version = "dev"

const (
    HandshakeTimeout = 10 * time.Second
    IdleTimeout      = 300 * time.Second // 5 minutes
)

var (
    bindAddr    = flag.String("bind", "0.0.0.0", "Address to bind to")
    port        = flag.Int("port", 443, "Port to listen and proxy (default 443)")
    whitelist   = flag.String("whitelist", "", "Path to file with allowed domains (one per line)")
    allowDomains = flag.String("domains", "", "Comma-separated list of allowed domains")
    allowCIDR   = flag.String("allow-from", "0.0.0.0/0", "CIDR of allowed client IPs")
    metricsAddr  = flag.String("metrics-addr", "", "Address for Prometheus metrics (e.g. 127.0.0.1:2112). Leave empty to disable.")
    showVersion = flag.Bool("v", false, "Show version")
)

// Prometheus Metrics
var (
    opsProcessed = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "tlsproxy_requests_total",
	Help: "The total number of processed requests",
    }, []string{"status", "target"})

    activeConns = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "tlsproxy_active_connections",
	Help: "Current number of active binary streams",
    })
)

var (
    allowedDomainsMap = make(map[string]bool)
    allowedClientNet  *net.IPNet
)

func peekSNI(r io.Reader) (string, []byte, error) {
    header := make([]byte, 5)
    if _, err := io.ReadFull(r, header); err != nil {
	return "", nil, err
    }
    if header[0] != 0x16 {
	return "", header, fmt.Errorf("not a TLS handshake")
    }
    length := binary.BigEndian.Uint16(header[3:5])
    payload := make([]byte, length)
    if _, err := io.ReadFull(r, payload); err != nil {
	return "", header, err
    }
    entirePacket := append(header, payload...)
    pos := 38 
    if pos+1 > len(payload) { return "", entirePacket, nil }
    pos += int(payload[pos]) + 1
    if pos+2 > len(payload) { return "", entirePacket, nil }
    pos += int(binary.BigEndian.Uint16(payload[pos:pos+2])) + 2
    if pos+1 > len(payload) { return "", entirePacket, nil }
    pos += int(payload[pos]) + 1
    if pos+2 > len(payload) { return "", entirePacket, nil }
    extLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
    pos += 2
    end := pos + extLen
    for pos+4 <= end {
	extType := binary.BigEndian.Uint16(payload[pos : pos+2])
	extLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
	pos += 4
	if extType == 0 && pos+5 <= end {
	    nameLen := int(binary.BigEndian.Uint16(payload[pos+3 : pos+5]))
	    if pos+5+nameLen <= end {
		return string(payload[pos+5 : pos+5+nameLen]), entirePacket, nil
	    }
	}
	pos += extLen
    }
    return "", entirePacket, nil
}

// watchdog updates the deadline on every read/write to prevent idle connections
type watchdogConn struct {
    net.Conn
    timeout time.Duration
}

func (w *watchdogConn) Read(b []byte) (n int, err error) {
    w.Conn.SetDeadline(time.Now().Add(w.timeout))
    return w.Conn.Read(b)
}

func (w *watchdogConn) Write(b []byte) (n int, err error) {
    w.Conn.SetDeadline(time.Now().Add(w.timeout))
    return w.Conn.Write(b)
}

func loadWhitelist(path string) {
    file, err := os.Open(path)
    if err != nil {
	log.Printf("Warning: could not open whitelist file: %v", err)
	return
    }
    defer file.Close()
    scanner := bufio.NewScanner(file)
    for scanner.Scan() {
	domain := strings.TrimSpace(scanner.Text())
	if domain != "" && !strings.HasPrefix(domain, "#") {
	    allowedDomainsMap[domain] = true
	}
    }
}

func handle(clientConn net.Conn) {
    activeConns.Inc()
    defer activeConns.Dec()
    defer clientConn.Close()

    // Check Client IP
    remoteIP := clientConn.RemoteAddr().(*net.TCPAddr).IP
    if !allowedClientNet.Contains(remoteIP) {
	log.Printf("[REJECTED IP] %s is not in %s", remoteIP, *allowCIDR)
	opsProcessed.WithLabelValues("ip_rejected", "none").Inc()
	return
    }

    clientConn.SetDeadline(time.Now().Add(HandshakeTimeout))

    hostname, initialData, err := peekSNI(clientConn)
    if err != nil || hostname == "" {
	log.Printf("[%s] SNI error: %v", remoteIP, err)
	opsProcessed.WithLabelValues("sni_error", "unknown").Inc()
	return
    }

    // Check Domain Whitelist
    if len(allowedDomainsMap) > 0 && !allowedDomainsMap[hostname] {
	log.Printf("[REJECTED DOMAIN] %s tried to access %s", remoteIP, hostname)
	opsProcessed.WithLabelValues("domain_rejected", hostname).Inc()
	return
    }

    targetAddr := fmt.Sprintf("%s:%d", hostname, *port)
    proxyStr := os.Getenv("HTTP_PROXY")
    if proxyStr == "" {
	proxyStr = os.Getenv("http_proxy")
    }

    var targetConn net.Conn
    var readerAfterConnect io.Reader
    var mode string

    if proxyStr != "" {
	pURL, _ := url.Parse(proxyStr)
	mode = fmt.Sprintf("[PROXY] via %s", pURL.Host)

	targetConn, err = net.DialTimeout("tcp", pURL.Host, HandshakeTimeout)
	if err != nil {
	    log.Printf("Proxy dial error: %v", err)
	    opsProcessed.WithLabelValues("proxy_error", hostname).Inc()
	    return
	}
	targetConn.SetDeadline(time.Now().Add(HandshakeTimeout))

	fmt.Fprintf(targetConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr, targetAddr)
	br := bufio.NewReader(targetConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
	    log.Printf("Proxy CONNECT failed for %s", targetAddr)
	    opsProcessed.WithLabelValues("connect_failed", hostname).Inc()
	    targetConn.Close()
	    return
	}
	readerAfterConnect = br
    } else {
	mode = "[DIRECT]"
	targetConn, err = net.DialTimeout("tcp", targetAddr, HandshakeTimeout)
	if err != nil {
	    log.Printf("Direct dial error: %v", err)
	    opsProcessed.WithLabelValues("direct_error", hostname).Inc()
	    return
	}
	readerAfterConnect = targetConn
    }
    defer targetConn.Close()

    log.Printf("%s %s -> %s", mode, remoteIP, targetAddr)
    opsProcessed.WithLabelValues("success", hostname).Inc()

    // Reset deadlines for data transfer
    clientConn.SetDeadline(time.Now().Add(IdleTimeout))
    targetConn.SetDeadline(time.Now().Add(IdleTimeout))

    wClient := &watchdogConn{Conn: clientConn, timeout: IdleTimeout}
    wTarget := &watchdogConn{Conn: targetConn, timeout: IdleTimeout}

    wTarget.Write(initialData)

    done := make(chan struct{})
    go func() { io.Copy(wTarget, wClient); done <- struct{}{} }()
    go func() { io.Copy(wClient, readerAfterConnect); done <- struct{}{} }()

    <-done
    log.Printf("[CLOSED] %s <-> %s", remoteIP, targetAddr)
}

func main() {
    flag.Parse()

    if *showVersion {
	fmt.Printf("Transparent TLS L4 Proxy version: %s\n", version)
	return
    }

    // 1. Setup Client IP Whitelist
    _, ipNet, err := net.ParseCIDR(*allowCIDR)
    if err != nil {
	log.Fatalf("Invalid allow-from CIDR: %v", err)
    }
    allowedClientNet = ipNet

    // 2. Setup Domain Whitelist
    if *allowDomains != "" {
	for _, d := range strings.Split(*allowDomains, ",") {
	    allowedDomainsMap[strings.TrimSpace(d)] = true
	}
    }
    if *whitelist != "" {
	loadWhitelist(*whitelist)
    }

    listenAddr := fmt.Sprintf("%s:%d", *bindAddr, *port)
    ln, err := net.Listen("tcp", listenAddr)
    if err != nil {
	log.Fatalf("Fatal: %v", err)
    }

    log.Printf("Transparent TLS L4 Proxy %s started on %s", version, listenAddr)
    log.Printf("Starting with HTTP_PROXY: %s", os.Getenv("HTTP_PROXY"))
    log.Printf("Allowed clients: %s", *allowCIDR)
    if len(allowedDomainsMap) > 0 {
	log.Printf("Whitelisted domains: %d", len(allowedDomainsMap))
    } else {
	log.Printf("Whitelisted domains: ALL (Warning: Open Proxy)")
    }

    // Listen for metrics if configured
    if *metricsAddr != "" {
	go func() {
	    log.Printf("Metrics starting at http://%s/metrics", *metricsAddr)
	    http.Handle("/metrics", promhttp.Handler())
	    if err := http.ListenAndServe(*metricsAddr, nil); err != nil {
		log.Printf("Metrics server failed: %v", err)
	    }
	}()
    }

    for {
	conn, err := ln.Accept()
	if err != nil {
	    continue
	}
	go handle(conn)
    }
}