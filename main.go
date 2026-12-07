package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	_ "modernc.org/sqlite"
)

const (
	SESSION_HEADER = "x-opencode-session"
	ZEN_DEFAULT    = "https://opencode.ai/zen/go"
	ERROR_STATUS   = 400
	LOG_BODY_MAX   = 1 << 12
	UPGRADE_HEADER = "Upgrade"
	USAGE_LINE_MAX = 1 << 20
	KEY_BYTES      = 4
	NEWLINE        = "\n"
	DATA_MARKER    = "data:"
	USAGE_MARKER   = "usage"
	PII_MASK       = "«%s:%s»"
	PII_BYTES      = 6
	SECRET_BYTES   = 32
	MASK_TAIL      = 40
	PII_FIELD      = "prompt_cache_key"
	PII_DB_FILE    = "ocproxy.db"
	STREAM_TYPE    = "text/event-stream"
	JSON_TYPE      = "application/json"
	DONE_MARKER    = "[DONE]"
	CHUNK_SIZE     = 1 << 14
	ANTHROPIC_PATH = "/v1/messages"
	EVENT_MARKER   = "event:"
	BLOCK_DELTA    = "content_block_delta"
	BLOCK_STOP     = "content_block_stop"
	MSG_STOP       = "message_stop"
	TEXT_DELTA     = "text_delta"
	JSON_DELTA     = "input_json_delta"
)

const (
	IMAGE_PREFIX    = "data:image/"
	IMAGE_MIN_BYTES = 1024
	PNG_PREFIX      = "data:image/png;base64,"
	PNG_TYPE        = "image/png"
	OCR_BIN         = "tesseract"
	OCR_LANG        = "por"
	OCR_MODE        = "3"
	OCR_FALLBACK    = "11"
	OCR_BLOCK       = "6"
	OCR_ORIENT      = "0"
	OCR_SCALE       = 2
	OCR_ZOOM        = 3
	OCR_BIG         = 2000000
	OCR_THIN        = 12
	OCR_TIMEOUT     = 20 * time.Second
	OCR_SCORE       = 60.0
	TSV_CELLS       = 12
	BLOT_PAD        = 4
	LABEL_SCORE     = 0.8
	BLOCKED         = "blocked:"
	IMAGE_CACHE     = 16
)

const (
	UPSTREAM_TIMEOUT = 90 * time.Second
	DIAL_TIMEOUT     = 10 * time.Second
	TLS_TIMEOUT      = 10 * time.Second
	HEADER_TIMEOUT   = 30 * time.Second
	IDLE_TIMEOUT     = 90 * time.Second
	POOL_SIZE        = 100
	KEEPALIVE        = 30 * time.Second
)

type ocproxy struct {
	url    *url.URL
	proxy  *httputil.ReverseProxy
	secret []byte
	rules  []rule
	vault  *vault
	max    int64
	wait   time.Duration
	image  bool
	cache  *cache
}

type reader struct {
	io.Reader
	io.Closer
}

type prompt struct {
	Model          string `json:"model"`
	PromptCacheKey string `json:"prompt_cache_key"`
}

type state struct {
	key     string
	model   string
	session string
	start   time.Time
	header  time.Time
	status  int
	usage   *usage
}

type usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type payload struct {
	Usage    usage `json:"usage"`
	Message  struct {
		Usage usage `json:"usage"`
	} `json:"message"`
	Response struct {
		Usage usage `json:"usage"`
	} `json:"response"`
}

type spec struct {
	kind  string
	expr  string
	check func(string) bool
}

type rule struct {
	kind  string
	expr  *regexp.Regexp
	check func(string) bool
}

type vault struct {
	mu    sync.Mutex
	items map[string]string
	store *store
}

type store struct {
	db   *sql.DB
	aead cipher.AEAD
}

func keyring() (cipher.AEAD, []byte, error) {
	raw := strings.TrimSpace(os.Getenv("PII_KEY"))
	if raw == "" {
		return nil, nil, fmt.Errorf("PII_KEY ausente: defina a chave AES-256 em base64")
	}

	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("PII_KEY invalida: %w", err)
	}

	if len(key) != SECRET_BYTES {
		return nil, nil, fmt.Errorf("PII_KEY deve ter %d bytes (tem %d)", SECRET_BYTES, len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("PII_KEY: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("PII_KEY: %w", err)
	}

	h := sha256.New()
	h.Write([]byte("ocproxy-mask"))
	h.Write(key)

	return aead, h.Sum(nil), nil
}

func dbfile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return PII_DB_FILE
	}

	dir := filepath.Join(home, ".local", "share", "mcp", "ocproxy")

	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("WARN: pii db dir: %s", err.Error())
	}

	return filepath.Join(dir, PII_DB_FILE)
}

func connect(path string, aead cipher.AEAD) (*store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("pii db: %w", err)
	}

	db.SetMaxOpenConns(1)

	prep := []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA busy_timeout=5000",
		"CREATE TABLE IF NOT EXISTS vault(mask TEXT PRIMARY KEY, blob BLOB NOT NULL, ts INTEGER NOT NULL)",
		"CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, blob BLOB NOT NULL, ts INTEGER NOT NULL)",
	}

	for _, q := range prep {
		if _, err := db.Exec(q); err != nil {
			return nil, fmt.Errorf("pii db: %w", err)
		}
	}

	return &store{db: db, aead: aead}, nil
}

func (s *store) seal(plain string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())

	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	return s.aead.Seal(nonce, nonce, []byte(plain), nil), nil
}

func (s *store) open(blob []byte) (string, error) {
	size := s.aead.NonceSize()

	if len(blob) < size {
		return "", fmt.Errorf("blob cifrado curto")
	}

	plain, err := s.aead.Open(nil, blob[:size], blob[size:], nil)
	if err != nil {
		return "", err
	}

	return string(plain), nil
}

type rewriter struct {
	inner  io.ReadCloser
	vault  *vault
	args   map[int]*strings.Builder
	text   strings.Builder
	repl   *strings.Replacer
	carry  []byte
	out    []byte
	in     []byte
	err    error
	done   bool
	events bool
	name   string
	index  int
}

type stream struct {
	inner io.ReadCloser
	state *state
	carry []byte
	timer *time.Timer
	wait  time.Duration
}

type tag struct{}

type failure struct {
	Code    int    `json:"code"`
	Error   string `json:"error"`
	Details any    `json:"details"`
}

type health struct {
	Status string `json:"status"`
}

func new() (*ocproxy, error) {
	raw := cmp.Or(os.Getenv("ZEN_URL"), ZEN_DEFAULT)

	upstream, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ZEN_URL invalida (%q): %w", raw, err)
	}

	if upstream.Scheme == "" {
		return nil, fmt.Errorf("ZEN_URL invalida (%q): esquema ausente", raw)
	}

	anthropic, err := parseURL("ANTHROPIC_URL")
	if err != nil {
		return nil, err
	}

	aead, secret, err := keyring()
	if err != nil {
		return nil, err
	}

	path := os.Getenv("PII_DB")
	if path == "" {
		path = dbfile()
	}

	st, err := connect(path, aead)
	if err != nil {
		return nil, err
	}

	vault := &vault{items: map[string]string{}, store: st}
	if err := vault.load(); err != nil {
		return nil, err
	}

	z := &ocproxy{
		url:    upstream,
		secret: secret,
		vault:  vault,
		max:    integer("MAX_BODY_SIZE", 1<<26),
		wait:   seconds("UPSTREAM_TIMEOUT", UPSTREAM_TIMEOUT),
		image:  boolean("PII_IMAGE", true),
		cache:  &cache{items: map[string]string{}, store: st},
	}

	rules, err := patterns()
	if err != nil {
		return nil, err
	}

	z.rules = rules

	z.proxy = &httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			strip(req.Out.Header)
			req.SetURL(target(upstream, anthropic, req.In.URL.Path))
			req.SetXForwarded()
		},
		FlushInterval: -1,
		Transport:     transport(z.wait),
		ModifyResponse: func(res *http.Response) error {
			state := stateOf(res.Request.Context())
			state.header = time.Now()
			state.status = res.StatusCode

			if res.StatusCode < ERROR_STATUS {
				res.Body = watch(unwrap(res, z), state, z.wait)
				return nil
			}

			report(res)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			fail(w, r, 502, "Upstream falhou", err.Error())
		},
	}

	if !z.image {
		log.Printf("WARN: PII_IMAGE=false, imagens seguem sem inspeção")
	}

	return z, nil
}

func target(upstream *url.URL, anthropic *url.URL, path string) *url.URL {
	if anthropic == nil {
		return upstream
	}

	if strings.HasPrefix(path, ANTHROPIC_PATH) {
		return anthropic
	}

	return upstream
}

func parseURL(name string) (*url.URL, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return nil, nil
	}

	link, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s invalida (%q): %w", name, raw, err)
	}

	if link.Scheme == "" {
		return nil, fmt.Errorf("%s invalida (%q): esquema ausente", name, raw)
	}

	return link, nil
}

func strip(header http.Header) {
	upgrade := header.Get(UPGRADE_HEADER)
	if upgrade == "" {
		return
	}

	log.Printf("WARN: upgrade %q ignorado, upstream nao negocia protocolo", upgrade)

	header.Del("Connection")
	header.Del(UPGRADE_HEADER)
	header.Del("HTTP2-Settings")
	header.Del("Proxy-Connection")
	header.Del("Keep-Alive")
}

func seconds(name string, fallback time.Duration) time.Duration {
	return time.Duration(integer(name, int64(fallback/time.Second))) * time.Second
}

func transport(wait time.Duration) *http.Transport {
	dial := &net.Dialer{Timeout: DIAL_TIMEOUT, KeepAlive: KEEPALIVE}

	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dial.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          POOL_SIZE,
		MaxIdleConnsPerHost:   POOL_SIZE,
		IdleConnTimeout:       IDLE_TIMEOUT,
		TLSHandshakeTimeout:   TLS_TIMEOUT,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: wait,
	}
}

func integer(name string, fallback int64) int64 {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}

	v, err := strconv.ParseInt(raw, 10, 64)
	if err == nil {
		if v > 0 {
			return v
		}
	}

	log.Printf("WARN: %s invalida (%q), usando %d", name, raw, fallback)
	return fallback
}

func boolean(name string, fallback bool) bool {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}

	value, err := strconv.ParseBool(raw)
	if err != nil {
		log.Printf("WARN: %s invalida (%q), usando %t", name, raw, fallback)
		return fallback
	}

	return value
}

func body(raw []byte) prompt {
	p := &prompt{}
	if err := json.Unmarshal(raw, p); err != nil {
		return prompt{}
	}

	return *p
}

func stateOf(ctx context.Context) *state {
	s, ok := ctx.Value(tag{}).(*state)
	if ok {
		return s
	}

	return &state{}
}

func model(p prompt) string {
	return cmp.Or(p.Model, "-")
}

func bearer(header string) string {
	prefix := "Bearer "

	if !strings.HasPrefix(header, prefix) {
		return ""
	}

	return strings.TrimSpace(strings.TrimPrefix(header, prefix))
}

func key(r *http.Request) string {
	raw := cmp.Or(bearer(r.Header.Get("Authorization")), strings.TrimSpace(r.Header.Get("x-api-key")))

	if raw == "" {
		return "-"
	}

	sum := sha256.Sum256([]byte(raw))

	return hex.EncodeToString(sum[:KEY_BYTES])
}

func patterns() ([]rule, error) {
	specs := []spec{
		{kind: "ssh", expr: `(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`},
		{kind: "gpg", expr: `(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----`},
		{kind: "putty", expr: `(?s)PuTTY-User-Key-File-\d+:.*?Private-MAC:\s*[0-9a-fA-F]+`},
		{kind: "dsn", expr: `(?i)\b(?:postgres|postgresql|mysql|mariadb|mongodb|mongodb\+srv|redis|rediss|amqp|amqps|sqlserver|mssql|clickhouse)://[^\s:@/]*:[^\s@/]*@[^\s"'<>\\)]+`},
		{kind: "jwt", expr: `\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`},
		{kind: "bearer", expr: `(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{16,}`},
		{kind: "basic", expr: `(?i)\bbasic\s+[A-Za-z0-9+/=]{16,}`},
		{kind: "openai", expr: `\bsk-(?:ant-)?[A-Za-z0-9_\-]{20,}`},
		{kind: "stripe", expr: `\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}`},
		{kind: "google", expr: `\bAIza[0-9A-Za-z_\-]{35}`},
		{kind: "slack", expr: `\bxox[baprs]-[A-Za-z0-9\-]{10,}`},
		{kind: "npm", expr: `\bnpm_[A-Za-z0-9]{36}`},
		{kind: "sendgrid", expr: `\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}`},
		{kind: "huggingface", expr: `\bhf_[A-Za-z0-9]{30,}`},
		{kind: "sentry", expr: `https://[0-9a-f]{16,}@[A-Za-z0-9.\-]*ingest\.sentry\.io/\d+`},
		{kind: "aws", expr: `(?i)aws_?(?:secret_?access_?key|access_?key_?id|session_?token)\s*[=:]\s*["']?[A-Za-z0-9/+=]{16,}`},
		{kind: "aws", expr: `\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b`},
		{kind: "arn", expr: `\barn:aws(?:-[a-z]+)*:[a-z0-9-]+:[a-z0-9-]*:[a-z0-9-]*:[^\s"'<>]+`},
		{kind: "order", expr: `\b\d{3}-\d{7}-\d{7}\b`},
		{kind: "github", expr: `\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})`},
		{kind: "gitlab", expr: `\bgl(?:pat|rt|dt|cbt|ptt|soat|imt|ffct|oas|agent)-[A-Za-z0-9_.\-]{20,}`},
		{kind: "ocid", expr: `\bocid1\.[a-z0-9]+\.oc[0-9]+\.[a-z0-9-]*\.[a-z0-9]+\b`},
		{kind: "cpf", expr: `\b\d{3}[.\s-]?\d{3}[.\s-]?\d{3}[.\s-]?\d{2}\b`, check: cpf},
		{kind: "cpf", expr: `\b\d{11}\b`, check: cpf},
		{kind: "cnpj", expr: `\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b`, check: cnpj},
		{kind: "cnpj", expr: `\b\d{14}\b`, check: cnpj},
		{kind: "pis", expr: `\b\d{3}\.?\d{5}\.?\d{2}-?\d\b`, check: pis},
		{kind: "pis", expr: `\b\d{11}\b`, check: pis},
		{kind: "cep", expr: `(?i)\bcep\b[\s:=\-]*\d{5}-?\d{3}\b`, check: cep},
		{kind: "cep", expr: `\b\d{5}-\d{3}\b`, check: cep},
		{kind: "email", expr: `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`},
		{kind: "card", expr: `\b\d{13,19}\b`, check: luhn},
		{kind: "card", expr: `\b\d{4}(?:[ -]\d{4}){2,4}\b`, check: luhn},
		{kind: "phone", expr: `(?:\+55[\s-]?(?:\d{2}[\s-]?)?9?\d{4}[\s-]?\d{4}|\(\d{2,3}\)[\s-]?9?\d{4}[\s-]?\d{4})`},
		{kind: "phone", expr: `\b\(?\d{2}\)?[\s.-]?9?[\s.-]?\d{4}[\s.-]?\d{4}\b`, check: phone},
		{kind: "url", expr: `(?i)\b(?:https?|ftp|sftp)://[^\s:@/]+:[^\s@/]+@[^\s"'<>\\)]+`},
		{kind: "dsn", expr: `(?i)\b(?:server|data source)\s*=\s*[^;\n]{1,120}(?:;[^;\n]{1,120})*?;\s*(?:password|pwd)\s*=\s*[^;\n]{0,120}`},
		{kind: "cred", expr: `(?i)\b(?:password|pwd)\s*=\s*[^;"'\s]{3,}`},
		{kind: "address", expr: `\b(?i:rua|r\.|av\.|avenida|travessa|alameda|estrada|rodovia|pra[çc]a|p[çc]a\.|beco|largo|viela|condom[íi]nio|conjunto|residencial|loteamento|ch[áa]cara|s[íi]tio|fazenda)\s+[A-Za-z0-9á-úÁ-Ú.\-']+(?:\s+[A-Za-z0-9á-úÁ-Ú.\-']+){0,4}(?:[,\s]+\d{1,6}(?:[-\s/]\d{1,5})?)?`, check: address},
	}

	rules := make([]rule, 0, len(specs))

	for _, item := range specs {
		expr, err := regexp.Compile(item.expr)
		if err != nil {
			return nil, fmt.Errorf("pii %s: %w", item.kind, err)
		}

		rules = append(rules, rule{kind: item.kind, expr: expr, check: item.check})
	}

	return rules, nil
}

func redact(z *ocproxy, raw []byte) ([]byte, error) {
	if !json.Valid(raw) {
		return raw, nil
	}

	body := any(nil)

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("pii: %w", err)
	}

	next, err := scrub(body, z.rules, z.secret, z.vault, z.image, z.cache)
	if err != nil {
		return nil, err
	}

	return encode(next)
}

func encode(body any) ([]byte, error) {
	buf := &bytes.Buffer{}

	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(body); err != nil {
		return nil, fmt.Errorf("pii: %w", err)
	}

	return bytes.TrimSuffix(buf.Bytes(), []byte(NEWLINE)), nil
}

func scrub(value any, rules []rule, secret []byte, v *vault, enabled bool, c *cache) (any, error) {
	switch item := value.(type) {
	case map[string]any:
		handled, err := censoredBlock(item, rules, enabled, c)
		if err != nil {
			return nil, err
		}

		if handled {
			return item, nil
		}

		for name, inner := range item {
			if name == PII_FIELD {
				continue
			}

			if text, ok := inner.(string); ok {
				next, masked := maskfield(name, text, secret, v)
				if masked {
					item[name] = next
					continue
				}
			}

			next, err := scrub(inner, rules, secret, v, enabled, c)
			if err != nil {
				return nil, err
			}

			item[name] = next
		}

		return item, nil
	case []any:
		for i, inner := range item {
			next, err := scrub(inner, rules, secret, v, enabled, c)
			if err != nil {
				denied := &refusal{}
				if errors.As(err, &denied) {
					if imagePart(inner) {
						log.Printf("WARN: imagem omitida: %s", denied.reason)
						item[i] = note(denied.reason)
						continue
					}
				}

				return nil, err
			}

			item[i] = next
		}

		return item, nil
	case string:
		return shield(item, rules, secret, v, enabled, c)
	}

	return value, nil
}

func maskfield(name string, text string, secret []byte, v *vault) (string, bool) {
	kind, ok := field(name)
	if !ok {
		return text, false
	}

	if text == "" {
		return text, true
	}

	if strings.HasPrefix(text, IMAGE_PREFIX) {
		return text, false
	}

	if strings.HasPrefix(text, "«") {
		return text, true
	}

	mask := stamp(kind, text, secret)
	v.keep(mask, text)

	return mask, true
}

func field(name string) (string, bool) {
	for _, token := range strings.FieldsFunc(name, split) {
		key := normalize(token)
		if key == "" {
			continue
		}

		for _, term := range fields() {
			if key == term {
				return term, true
			}
		}
	}

	return "", false
}

func split(r rune) bool {
	switch r {
	case '_', '-', '.', ' ':
		return true
	}

	return false
}

func normalize(s string) string {
	b := strings.Builder{}

	for _, r := range strings.ToLower(s) {
		if r < 'a' {
			continue
		}

		if r > 'z' {
			continue
		}

		b.WriteRune(r)
	}

	return b.String()
}

func fields() []string {
	return []string{
		"cpf", "cnpj", "rg", "cnh", "pis", "nis", "cns", "cep",
		"email", "mail", "telefone", "phone", "tel", "celular", "mobile", "cell", "whatsapp",
		"senha", "password", "passwd", "pwd", "pin", "otp",
		"card", "cartao", "cvv", "cvc",
		"token", "secret", "apikey", "credential",
		"pix", "iban", "agencia", "agency", "conta", "account", "matricula",
		"titular", "holder", "passaporte", "passport",
		"endereco", "address", "street", "nascimento", "birth", "birthday",
	}
}

func clean(text string) (string, error) {
	raw, err := blob(text)
	if err != nil {
		return "", err
	}

	pic, err := picture(raw)
	if err != nil {
		return "", err
	}

	out, err := render(pic)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%s%s", PNG_PREFIX, base64.StdEncoding.EncodeToString(out)), nil
}

func shield(text string, rules []rule, secret []byte, v *vault, enabled bool, c *cache) (string, error) {
	if strings.HasPrefix(text, IMAGE_PREFIX) {
		if !enabled {
			link, err := clean(text)
			if err != nil {
				return "", deny(err)
			}

			return link, nil
		}

		if len(text) < IMAGE_MIN_BYTES {
			link, err := clean(text)
			if err != nil {
				return "", deny(err)
			}

			return link, nil
		}

		link, err := censored(text, rules, c)
		if err != nil {
			return "", deny(err)
		}

		return link, nil
	}

	spans := scanText(text, rules)

	if len(spans) == 0 {
		return text, nil
	}

	b := strings.Builder{}
	last := 0

	for _, s := range spans {
		b.WriteString(text[last:s.start])

		value := text[s.start:s.end]
		mask := stamp(s.kind, value, secret)
		v.keep(mask, value)

		b.WriteString(mask)
		last = s.end
	}

	b.WriteString(text[last:])

	return b.String(), nil
}

type span struct {
	start int
	end   int
	kind  string
}

func gather(text string, rules []rule) []span {
	out := []span{}

	for _, r := range rules {
		for _, idx := range r.expr.FindAllStringIndex(text, -1) {
			value := text[idx[0]:idx[1]]

			if r.check != nil {
				if !r.check(value) {
					continue
				}
			}

			out = append(out, span{start: idx[0], end: idx[1], kind: r.kind})
		}
	}

	slices.SortFunc(out, order)

	return resolve(out)
}

func order(a, b span) int {
	if a.start != b.start {
		return cmp.Compare(a.start, b.start)
	}

	if a.end != b.end {
		return cmp.Compare(b.end, a.end)
	}

	return cmp.Compare(a.kind, b.kind)
}

func resolve(spans []span) []span {
	out := []span{}
	end := 0

	for _, s := range spans {
		if s.start < end {
			continue
		}

		out = append(out, s)
		end = s.end
	}

	return out
}

func stamp(kind string, value string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(fmt.Sprintf("%s:%s", kind, value)))

	return fmt.Sprintf(PII_MASK, kind, hex.EncodeToString(mac.Sum(nil)[:PII_BYTES]))
}

func imagePart(value any) bool {
	item, ok := value.(map[string]any)
	if !ok {
		return false
	}

	kind, ok := item["type"].(string)
	if !ok {
		return false
	}

	if kind == "image_url" {
		return true
	}

	return kind == "image"
}

func note(reason string) map[string]any {
	return map[string]any{"type": "text", "text": fmt.Sprintf("«imagem omitida: %s»", reason)}
}

type cache struct {
	mu    sync.Mutex
	items map[string]string
	order []string
	store *store
}

func (c *cache) get(key string) (string, bool) {
	c.mu.Lock()
	value, ok := c.items[key]
	c.mu.Unlock()

	if ok {
		return value, true
	}

	if c.store == nil {
		return "", false
	}

	blob := []byte{}

	if err := c.store.db.QueryRow("SELECT blob FROM cache WHERE key = ?", key).Scan(&blob); err != nil {
		return "", false
	}

	value, err := c.store.open(blob)
	if err != nil {
		return "", false
	}

	c.remember(key, value)

	return value, true
}

func (c *cache) put(key string, value string) {
	c.remember(key, value)

	if c.store == nil {
		return
	}

	blob, err := c.store.seal(value)
	if err != nil {
		log.Printf("WARN: cache seal: %s", err.Error())
		return
	}

	if _, err := c.store.db.Exec("INSERT OR REPLACE INTO cache(key, blob, ts) VALUES(?, ?, ?)", key, blob, time.Now().Unix()); err != nil {
		log.Printf("WARN: cache persist: %s", err.Error())
	}
}

func (c *cache) remember(key string, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.items[key]; !ok {
		c.order = append(c.order, key)
	}

	c.items[key] = value

	if len(c.order) <= IMAGE_CACHE {
		return
	}

	old := c.order[0]
	c.order = c.order[1:]

	delete(c.items, old)
}

type refusal struct {
	reason string
}

func (r *refusal) Error() string {
	return r.reason
}

type word struct {
	text  string
	frame image.Rectangle
	score float64
	start int
	end   int
}

type line struct {
	words []word
	start int
	end   int
}

func blob(text string) ([]byte, error) {
	_, data, ok := strings.Cut(text, ",")
	if !ok {
		return nil, fmt.Errorf("imagem sem dados")
	}

	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, fmt.Errorf("imagem base64: %w", err)
	}

	return raw, nil
}

func censored(text string, rules []rule, c *cache) (string, error) {
	sum := sha256.Sum256([]byte(text))
	key := hex.EncodeToString(sum[:])

	value, ok := c.get(key)
	if ok {
		if strings.HasPrefix(value, BLOCKED) {
			return "", &refusal{reason: strings.TrimPrefix(value, BLOCKED)}
		}

		return value, nil
	}

	raw, err := blob(text)
	if err != nil {
		return "", err
	}

	out, err := censor(raw, rules)
	if err != nil {
		denied := &refusal{}
		if errors.As(err, &denied) {
			c.put(key, fmt.Sprintf("%s%s", BLOCKED, denied.reason))
		}

		return "", err
	}

	value = fmt.Sprintf("%s%s", PNG_PREFIX, base64.StdEncoding.EncodeToString(out))
	c.put(key, value)

	return value, nil
}

func censor(raw []byte, rules []rule) ([]byte, error) {
	pic, err := picture(raw)
	if err != nil {
		return nil, err
	}

	lines, err := recognize(raw, OCR_MODE, 1)
	if err != nil {
		return nil, err
	}

	failure := trust(lines, pic.Bounds())

	if failure == nil {
		if !thin(lines) {
			return render(paint(pic, marks(lines, rules)))
		}

		angle := orient(pic)

		canvas, found, turn, err := view(pic, OCR_BLOCK, angle, OCR_SCALE)
		if err == nil {
			if size(found) >= size(lines)/2 {
				return paintView(canvas, turn, found, rules, OCR_SCALE)
			}
		}

		return render(paint(pic, marks(lines, rules)))
	}

	angle := orient(pic)

	for _, scale := range zooms(pic) {
		for _, mode := range modes() {
			canvas, found, turn, err := view(pic, mode, angle, scale)
			if err != nil {
				continue
			}

			broken := trust(found, canvas.Bounds())
			if broken != nil {
				continue
			}

			out, err := paintView(canvas, turn, found, rules, scale)
			if err != nil {
				continue
			}

			if leaked(out) {
				continue
			}

			return out, nil
		}
	}

	for _, scale := range zooms(pic) {
		canvas, found, turn, err := view(invert(pic), OCR_BLOCK, 0, scale)
		if err != nil {
			continue
		}

		if trust(found, canvas.Bounds()) == nil {
		out, err := paintView(expand(pic, scale), turn, found, rules, scale)
		if err != nil {
			continue
		}

		if leaked(out) {
			continue
		}

		return out, nil
		}
	}

	if len(zooms(pic)) > 1 {
		for _, deg := range deskew() {
			spinned := spin(pic, deg)
			canvas, found, turn, err := view(spinned, OCR_BLOCK, 0, 1)
			if err != nil {
				continue
			}

			if trust(found, canvas.Bounds()) == nil {
				out, err := paintView(spinned, turn, found, rules, 1)
				if err != nil {
					continue
				}

				if leaked(out) {
					continue
				}

				return out, nil
			}
		}
	}

	if failure != nil {
		return nil, failure
	}

	return render(paint(pic, marks(lines, rules)))
}

func modes() []string {
	return []string{OCR_BLOCK, OCR_FALLBACK}
}

func zooms(pic image.Image) []int {
	bound := pic.Bounds()

	if bound.Dx()*bound.Dy() > OCR_BIG {
		return []int{OCR_SCALE}
	}

	return []int{OCR_SCALE, OCR_ZOOM}
}

func paintView(canvas image.Image, angle int, lines []line, rules []rule, scale int) ([]byte, error) {
	boxed := paint(canvas, marks(lines, rules))
	boxed = shrink(boxed, scale)

	if angle != 0 {
		boxed = rotate(boxed, -angle)
	}

	return render(boxed)
}

func view(pic image.Image, mode string, angle int, scale int) (image.Image, []line, int, error) {
	canvas, found, err := zoom(pic, 0, mode, scale)
	if err != nil {
		return nil, nil, 0, err
	}

	if angle == 0 {
		return canvas, found, 0, nil
	}

	base := mean(found)
	if base >= OCR_SCORE {
		return canvas, found, 0, nil
	}

	shot, text, err := zoom(pic, angle, mode, scale)
	if err != nil {
		return canvas, found, 0, nil
	}

	if mean(text) <= base {
		return canvas, found, 0, nil
	}

	return shot, text, angle, nil
}

func mean(lines []line) float64 {
	count := 0
	total := 0.0

	for _, l := range lines {
		for _, w := range l.words {
			count += 1
			total += w.score
		}
	}

	if count == 0 {
		return 0
	}

	return total / float64(count)
}

func size(lines []line) int {
	count := 0

	for _, l := range lines {
		count += len(l.words)
	}

	return count
}

func thin(lines []line) bool {
	count := 0
	total := 0

	for _, l := range lines {
		for _, w := range l.words {
			count += 1
			total += w.frame.Dy()
		}
	}

	if count == 0 {
		return false
	}

	return total/count < OCR_THIN
}

func zoom(pic image.Image, angle int, mode string, scale int) (image.Image, []line, error) {
	view := pic
	if angle != 0 {
		view = rotate(pic, angle)
	}

	canvas := expand(view, scale)

	raw, err := render(canvas)
	if err != nil {
		return nil, nil, err
	}

	lines, err := recognize(raw, mode, 1)
	if err != nil {
		return nil, nil, err
	}

	return canvas, lines, nil
}

func orient(pic image.Image) int {
	raw, err := render(pic)
	if err != nil {
		return 0
	}

	ctx, stop := context.WithTimeout(context.Background(), OCR_TIMEOUT)
	defer stop()

	cmd := exec.CommandContext(ctx, OCR_BIN, "stdin", "stdout", "--psm", OCR_ORIENT)
	cmd.Stdin = bytes.NewReader(raw)

	out, err := cmd.Output()
	if err != nil {
		return 0
	}

	return rotation(out)
}

func rotation(out []byte) int {
	for _, row := range strings.Split(string(out), NEWLINE) {
		if !strings.HasPrefix(row, "Rotate: ") {
			continue
		}

		value, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(row, "Rotate: ")))
		if err != nil {
			return 0
		}

		return value
	}

	return 0
}

func expand(pic image.Image, factor int) image.Image {
	bound := pic.Bounds()
	source := image.NewRGBA(bound)
	draw.Draw(source, bound, pic, bound.Min, draw.Src)

	low := bound.Min
	high := image.Pt(bound.Max.X-1, bound.Max.Y-1)

	sw := bound.Dx()
	sh := bound.Dy()
	width := sw * factor
	height := sh * factor

	tmp := image.NewRGBA(image.Rect(0, 0, width, sh))

	for y := 0; y < sh; y++ {
		for x := 0; x < width; x++ {
			ux := (float64(x)+0.5)/float64(factor) - 0.5
			ix := int(math.Floor(ux))
			fx := ux - float64(ix)

			c0 := sample(source, low, high, ix-1, y)
			c1 := sample(source, low, high, ix, y)
			c2 := sample(source, low, high, ix+1, y)
			c3 := sample(source, low, high, ix+2, y)

			tmp.SetRGBA(x, y, cubic(c0, c1, c2, c3, fx))
		}
	}

	canvas := image.NewRGBA(image.Rect(0, 0, width, height))

	for y := 0; y < height; y++ {
		uy := (float64(y)+0.5)/float64(factor) - 0.5
		iy := int(math.Floor(uy))
		fy := uy - float64(iy)

		for x := 0; x < width; x++ {
			c0 := vrow(tmp, x, iy-1, sh)
			c1 := vrow(tmp, x, iy, sh)
			c2 := vrow(tmp, x, iy+1, sh)
			c3 := vrow(tmp, x, iy+2, sh)

			canvas.SetRGBA(x, y, cubic(c0, c1, c2, c3, fy))
		}
	}

	return canvas
}

func vrow(pic *image.RGBA, x int, y int, h int) color.RGBA {
	if y < 0 {
		y = 0
	}

	if y >= h {
		y = h - 1
	}

	return pic.RGBAAt(x, y)
}

func cubic(c0 color.RGBA, c1 color.RGBA, c2 color.RGBA, c3 color.RGBA, t float64) color.RGBA {
	t2 := t * t
	t3 := t2 * t

	w0 := -0.5*t + t2 - 0.5*t3
	w1 := 1 - 2.5*t2 + 1.5*t3
	w2 := 0.5*t + 1.5*t2 - 1.5*t3
	w3 := -0.5*t2 + 0.5*t3

	return color.RGBA{
		R: clip(w0*float64(c0.R) + w1*float64(c1.R) + w2*float64(c2.R) + w3*float64(c3.R)),
		G: clip(w0*float64(c0.G) + w1*float64(c1.G) + w2*float64(c2.G) + w3*float64(c3.G)),
		B: clip(w0*float64(c0.B) + w1*float64(c1.B) + w2*float64(c2.B) + w3*float64(c3.B)),
		A: 255,
	}
}

func clip(v float64) uint8 {
	if v < 0 {
		return 0
	}

	if v > 255 {
		return 255
	}

	return uint8(v + 0.5)
}

func sample(src *image.RGBA, low image.Point, high image.Point, x int, y int) color.RGBA {
	if x < low.X {
		x = low.X
	}

	if x > high.X {
		x = high.X
	}

	if y < low.Y {
		y = low.Y
	}

	if y > high.Y {
		y = high.Y
	}

	return src.RGBAAt(x, y)
}

func mix(c00 color.RGBA, c10 color.RGBA, c01 color.RGBA, c11 color.RGBA, fx float64, fy float64) color.RGBA {
	top := lerp(c00, c10, fx)
	bottom := lerp(c01, c11, fx)

	return lerp(top, bottom, fy)
}

func lerp(a color.RGBA, b color.RGBA, t float64) color.RGBA {
	return color.RGBA{
		R: uint8(float64(a.R)*(1-t) + float64(b.R)*t),
		G: uint8(float64(a.G)*(1-t) + float64(b.G)*t),
		B: uint8(float64(a.B)*(1-t) + float64(b.B)*t),
		A: 255,
	}
}

func shrink(pic image.Image, factor int) image.Image {
	bound := pic.Bounds()
	source := image.NewRGBA(bound)
	draw.Draw(source, bound, pic, bound.Min, draw.Src)

	width := bound.Dx() / factor
	height := bound.Dy() / factor
	canvas := image.NewRGBA(image.Rect(0, 0, width, height))
	area := factor * factor

	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			red := 0
			green := 0
			blue := 0
			alpha := 0

			for dy := 0; dy < factor; dy++ {
				for dx := 0; dx < factor; dx++ {
					c := source.RGBAAt(bound.Min.X+x*factor+dx, bound.Min.Y+y*factor+dy)
					red += int(c.R)
					green += int(c.G)
					blue += int(c.B)
					alpha += int(c.A)
				}
			}

			canvas.SetRGBA(x, y, color.RGBA{R: uint8(red / area), G: uint8(green / area), B: uint8(blue / area), A: uint8(alpha / area)})
		}
	}

	return canvas
}

func invert(pic image.Image) image.Image {
	bound := pic.Bounds()
	canvas := image.NewRGBA(bound)

	for y := bound.Min.Y; y < bound.Max.Y; y++ {
		for x := bound.Min.X; x < bound.Max.X; x++ {
			r, g, b, a := pic.At(x, y).RGBA()
			canvas.SetRGBA(x, y, color.RGBA{R: uint8(255 - r>>8), G: uint8(255 - g>>8), B: uint8(255 - b>>8), A: uint8(a >> 8)})
		}
	}

	return canvas
}

func spin(pic image.Image, deg float64) image.Image {
	bound := pic.Bounds()
	source := image.NewRGBA(bound)
	draw.Draw(source, bound, pic, bound.Min, draw.Src)

	low := bound.Min
	high := image.Pt(bound.Max.X-1, bound.Max.Y-1)

	rad := deg * math.Pi / 180
	cos := math.Cos(rad)
	sin := math.Sin(rad)

	sw := float64(bound.Dx())
	sh := float64(bound.Dy())
	ow := int(math.Abs(sw*cos)+math.Abs(sh*sin)) + 1
	oh := int(math.Abs(sw*sin)+math.Abs(sh*cos)) + 1

	canvas := image.NewRGBA(image.Rect(0, 0, ow, oh))
	for i := range canvas.Pix {
		canvas.Pix[i] = 255
	}

	cx := sw / 2
	cy := sh / 2
	ox := float64(ow) / 2
	oy := float64(oh) / 2

	for y := 0; y < oh; y++ {
		for x := 0; x < ow; x++ {
			dx := float64(x) - ox
			dy := float64(y) - oy

			sx := cos*dx + sin*dy + cx
			sy := -sin*dx + cos*dy + cy

			if sx < -1 {
				continue
			}

			if sy < -1 {
				continue
			}

			if sx > sw {
				continue
			}

			if sy > sh {
				continue
			}

			ix := int(math.Floor(sx))
			iy := int(math.Floor(sy))
			fx := sx - float64(ix)
			fy := sy - float64(iy)

			c00 := sample(source, low, high, ix, iy)
			c10 := sample(source, low, high, ix+1, iy)
			c01 := sample(source, low, high, ix, iy+1)
			c11 := sample(source, low, high, ix+1, iy+1)

			canvas.SetRGBA(x, y, mix(c00, c10, c01, c11, fx, fy))
		}
	}

	return canvas
}

func deskew() []float64 {
	return []float64{-45, -30, -15, -10, 10, 15, 30, 45}
}

func leaked(out []byte) bool {
	pic, err := picture(out)
	if err != nil {
		return true
	}

	for _, scale := range []int{2, 3} {
		raw, err := render(expand(pic, scale))
		if err != nil {
			return true
		}

		for _, mode := range modes() {
			lines, err := recognize(raw, mode, 1)
			if err != nil {
				continue
			}

			for _, s := range scanText(joined(lines), nil) {
				if s.kind == "cpf" {
					return true
				}

				if s.kind == "cnpj" {
					return true
				}

				if s.kind == "pix" {
					return true
				}
			}
		}
	}

	return false
}

func picture(raw []byte) (image.Image, error) {
	pic, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("imagem ilegível: %w", err)
	}

	return pic, nil
}

func recognize(raw []byte, mode string, scale int) ([]line, error) {
	ctx, stop := context.WithTimeout(context.Background(), OCR_TIMEOUT)
	defer stop()

	cmd := exec.CommandContext(ctx, OCR_BIN, "stdin", "stdout", "-l", OCR_LANG, "--psm", mode, "tsv")
	cmd.Stdin = bytes.NewReader(raw)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ocr: %w", err)
	}

	lines, err := parse(out)
	if err != nil {
		return nil, err
	}

	if scale == 1 {
		return lines, nil
	}

	for i := range lines {
		for j := range lines[i].words {
			w := &lines[i].words[j]
			w.frame = image.Rect(w.frame.Min.X/scale, w.frame.Min.Y/scale, w.frame.Max.X/scale, w.frame.Max.Y/scale)
		}
	}

	return lines, nil
}

func parse(tsv []byte) ([]line, error) {
	rows := strings.Split(strings.TrimSuffix(string(tsv), NEWLINE), NEWLINE)
	lines := []line{}
	last := ""

	for _, row := range rows[1:] {
		cells := strings.Split(row, "\t")

		if len(cells) < TSV_CELLS {
			return nil, fmt.Errorf("ocr: linha tsv com %d campos", len(cells))
		}

		if cells[0] != "5" {
			continue
		}

		value := strings.TrimSpace(cells[11])
		if value == "" {
			continue
		}

		score, err := strconv.ParseFloat(cells[10], 64)
		if err != nil {
			return nil, fmt.Errorf("ocr confiança: %w", err)
		}

		left, err := strconv.Atoi(cells[6])
		if err != nil {
			return nil, fmt.Errorf("ocr left: %w", err)
		}

		top, err := strconv.Atoi(cells[7])
		if err != nil {
			return nil, fmt.Errorf("ocr top: %w", err)
		}

		width, err := strconv.Atoi(cells[8])
		if err != nil {
			return nil, fmt.Errorf("ocr width: %w", err)
		}

		height, err := strconv.Atoi(cells[9])
		if err != nil {
			return nil, fmt.Errorf("ocr height: %w", err)
		}

		key := fmt.Sprintf("%s/%s/%s", cells[2], cells[3], cells[4])
		if key != last {
			lines = append(lines, line{})
			last = key
		}

		index := len(lines) - 1
		lines[index].words = append(lines[index].words, word{
			text:  value,
			frame: image.Rect(left, top, left+width, top+height),
			score: score,
		})
	}

	return lines, nil
}

func trust(lines []line, bound image.Rectangle) error {
	count := 0
	total := 0.0

	for _, l := range lines {
		for _, w := range l.words {
			count += 1
			total += w.score
		}
	}

	if count == 0 {
		return &refusal{reason: fmt.Sprintf("nenhum texto reconhecido (%dx%d)", bound.Dx(), bound.Dy())}
	}

	mean := total / float64(count)

	if mean < OCR_SCORE {
		return &refusal{reason: fmt.Sprintf("texto ilegível em %dx%d (confiança %.0f%%, %d palavras)", bound.Dx(), bound.Dy(), mean, count)}
	}

	return nil
}

func joined(lines []line) string {
	b := strings.Builder{}
	at := 0

	for i := range lines {
		lines[i].start = at

		for j := range lines[i].words {
			w := &lines[i].words[j]

			if j != 0 {
				b.WriteString(" ")
				at += 1
			}

			w.start = at
			b.WriteString(w.text)
			at += len(w.text)
			w.end = at
		}

		lines[i].end = at
		b.WriteString(NEWLINE)
		at += 1
	}

	return b.String()
}

func cut(words []word) int {
	known := terms()

	for i, w := range words {
		if label(w.text, known) {
			return i + 1
		}
	}

	return -1
}

func label(text string, known []string) bool {
	value := plain(text)
	if value == "" {
		return false
	}

	for _, term := range known {
		if similar(value, term) {
			return true
		}
	}

	return false
}

func terms() []string {
	return []string{
		"cpf", "cnpj", "rg", "pis", "cep", "pix",
		"nome", "name", "email", "document", "documento",
		"telefone", "telephone", "phone", "tel", "fone", "fixo", "landline",
		"celular", "mobile", "cell", "cellphone",
		"cartao", "card", "titular", "holder",
		"associado", "member", "paciente", "patient", "cliente", "client", "customer",
		"socio", "partner", "nascimento", "birth", "birthday", "dob",
		"matricula", "registration", "enrollment",
		"endereco", "address", "street", "city", "zip", "zipcode", "postal",
		"passaporte", "passport", "cnh", "license",
		"agencia", "agency", "branch", "conta", "account",
	}
}

func similar(a string, b string) bool {
	longest := len(a)

	if len(b) > longest {
		longest = len(b)
	}

	if longest == 0 {
		return false
	}

	score := 1 - float64(distance(a, b))/float64(longest)

	return score >= LABEL_SCORE
}

func distance(a string, b string) int {
	x := []rune(a)
	y := []rune(b)
	prev := make([]int, len(y)+1)
	curr := make([]int, len(y)+1)

	for i := range prev {
		prev[i] = i
	}

	for i := 1; i <= len(x); i++ {
		curr[0] = i

		for j := 1; j <= len(y); j++ {
			cost := 1
			if x[i-1] == y[j-1] {
				cost = 0
			}

			curr[j] = min(prev[j]+1, curr[j-1]+1, prev[j-1]+cost)
		}

		copy(prev, curr)
	}

	return prev[len(y)]
}

func plain(text string) string {
	b := strings.Builder{}

	for _, r := range strings.ToLower(text) {
		r = fold(r)

		if r < 'a' {
			continue
		}

		if r > 'z' {
			continue
		}

		b.WriteRune(r)
	}

	return b.String()
}

func fold(r rune) rune {
	switch r {
	case '0':
		return 'o'
	case '1':
		return 'l'
	case '3':
		return 'e'
	case '5':
		return 's'
	case '8':
		return 'b'
	}

	return r
}

func scan(text string, rules []rule) []span {
	spans := append(gather(text, rules), gather(text, extra())...)
	spans = append(spans, pix(text)...)
	slices.SortFunc(spans, order)

	return resolve(spans)
}

func scanText(text string, rules []rule) []span {
	spans := append(gather(text, rules), gather(text, loose())...)
	spans = append(spans, pix(text)...)
	slices.SortFunc(spans, order)

	return resolve(spans)
}

func numbers() []rule {
	return []rule{
		{kind: "cpf", expr: regexp.MustCompile(`\b\d{3}[^0-9]{0,2}\d{3}[^0-9]{0,2}\d{3}[^0-9]{0,2}\d{2}\b`)},
		{kind: "cpf", expr: regexp.MustCompile(`\b\d{11}\b`)},
		{kind: "cnpj", expr: regexp.MustCompile(`\b\d{2}[^0-9]{0,2}\d{3}[^0-9]{0,2}\d{3}[^0-9]{0,2}\d{4}[^0-9]{0,2}\d{2}\b`)},
	}
}

func pix(text string) []span {
	out := []span{}
	expr := regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)

	for _, idx := range expr.FindAllStringIndex(text, -1) {
		if near(text, idx[0], idx[1]) {
			out = append(out, span{start: idx[0], end: idx[1], kind: "pix"})
		}
	}

	return out
}

func near(text string, start int, end int) bool {
	const WINDOW = 40

	low := start - WINDOW
	if low < 0 {
		low = 0
	}

	high := end + WINDOW
	if high > len(text) {
		high = len(text)
	}

	value := strings.ToLower(text[low:high])

	for _, term := range []string{"pix", "chave", "e2e", "evp"} {
		if strings.Contains(value, term) {
			return true
		}
	}

	return false
}

func extra() []rule {
	out := []rule{
		{kind: "name", expr: regexp.MustCompile(`[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ][a-záàâãéêíóôõúç]+(?:\s+(?:d[aeo]s?|e)\s+[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ][a-záàâãéêíóôõúç]+|\s+[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ][a-záàâãéêíóôõúç]+)+`), check: naming},
	}

	return append(out, loose()...)
}

func loose() []rule {
	out := []rule{
		{kind: "email", expr: regexp.MustCompile(`[A-Za-z0-9._%+\-]+[ ]*[@0ODQ][ ]*[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
	}

	return append(out, numbers()...)
}

func naming(value string) bool {
	words := strings.Fields(value)
	if len(words) == 0 {
		return false
	}

	first := plain(words[0])
	if first == "" {
		return false
	}

	for _, term := range headers() {
		if first == term {
			return false
		}
	}

	return true
}

func headers() []string {
	return []string{"dados", "ficha", "cadastro", "relatorio", "resumo", "lista", "consulta", "total", "sistema", "gestao", "informacoes", "observacoes", "anexo", "comprovante"}
}

func marks(lines []line, rules []rule) []image.Rectangle {
	text := joined(lines)
	spans := scan(text, rules)
	below := make([]bool, len(lines))
	boxes := []image.Rectangle{}

	for i, l := range lines {
		if cut(l.words) == len(l.words) {
			if i+1 < len(lines) {
				below[i+1] = true
			}
		}
	}

	for i, l := range lines {
		hits := make([]bool, len(l.words))

		for j, w := range l.words {
			hits[j] = hit(w, spans)
		}

		start := cut(l.words)
		if start >= 0 {
			for j := start; j < len(l.words); j++ {
				hits[j] = true
			}
		}

		if below[i] {
			for j := range hits {
				hits[j] = true
			}
		}

		bound := bounds(l.words)
		found := runs(l.words, hits)

		for j, box := range found {
			found[j] = image.Rect(box.Min.X, bound.Min.Y, box.Max.X, bound.Max.Y)
		}

		boxes = append(boxes, found...)
	}

	return boxes
}

func hit(w word, spans []span) bool {
	for _, s := range spans {
		if w.end <= s.start {
			continue
		}

		if w.start >= s.end {
			continue
		}

		return true
	}

	return false
}

func bounds(words []word) image.Rectangle {
	box := words[0].frame

	for _, w := range words[1:] {
		box = box.Union(w.frame)
	}

	return box
}

func runs(words []word, hits []bool) []image.Rectangle {
	out := []image.Rectangle{}
	box := image.Rectangle{}
	open := false

	for i, w := range words {
		if hits[i] {
			if !open {
				box = w.frame
				open = true
				continue
			}

			box = box.Union(w.frame)
			continue
		}

		if open {
			out = append(out, box)
			open = false
		}
	}

	if open {
		out = append(out, box)
	}

	return out
}

func paint(pic image.Image, boxes []image.Rectangle) image.Image {
	bound := pic.Bounds()
	canvas := image.NewRGBA(bound)
	draw.Draw(canvas, bound, pic, bound.Min, draw.Src)

	for _, box := range boxes {
		draw.Draw(canvas, box.Inset(-BLOT_PAD), image.NewUniform(color.Black), image.Point{}, draw.Src)
	}

	return canvas
}

func rotate(pic image.Image, angle int) image.Image {
	source := image.NewRGBA(pic.Bounds())
	draw.Draw(source, pic.Bounds(), pic, pic.Bounds().Min, draw.Src)

	bound := source.Bounds()
	width := bound.Dx()
	height := bound.Dy()

	turn := angle % 360
	if turn < 0 {
		turn += 360
	}

	switch turn {
	case 90:
		canvas := image.NewRGBA(image.Rect(0, 0, height, width))

		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				canvas.SetRGBA(height-1-y, x, source.RGBAAt(bound.Min.X+x, bound.Min.Y+y))
			}
		}

		return canvas
	case 180:
		canvas := image.NewRGBA(image.Rect(0, 0, width, height))

		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				canvas.SetRGBA(width-1-x, height-1-y, source.RGBAAt(bound.Min.X+x, bound.Min.Y+y))
			}
		}

		return canvas
	case 270:
		canvas := image.NewRGBA(image.Rect(0, 0, height, width))

		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				canvas.SetRGBA(y, width-1-x, source.RGBAAt(bound.Min.X+x, bound.Min.Y+y))
			}
		}

		return canvas
	}

	return source
}

func render(pic image.Image) ([]byte, error) {
	buf := &bytes.Buffer{}

	if err := png.Encode(buf, pic); err != nil {
		return nil, fmt.Errorf("imagem png: %w", err)
	}

	return buf.Bytes(), nil
}

func censoredBlock(item map[string]any, rules []rule, enabled bool, c *cache) (bool, error) {
	kind, ok := item["type"].(string)
	if !ok {
		return false, nil
	}

	if kind != "image" {
		return false, nil
	}

	src, ok := item["source"].(map[string]any)
	if !ok {
		if !enabled {
			return true, nil
		}

		return true, deny(errors.New("imagem sem origem"))
	}

	flavor, ok := src["type"].(string)
	if !ok {
		if !enabled {
			return true, nil
		}

		return true, deny(errors.New("imagem sem formato"))
	}

	if flavor != "base64" {
		if !enabled {
			return true, nil
		}

		return true, deny(fmt.Errorf("imagem %s nao inspecionavel", flavor))
	}

	value, ok := src["data"].(string)
	if !ok {
		if !enabled {
			return true, nil
		}

		return true, deny(errors.New("imagem sem dados"))
	}

	uri := fmt.Sprintf("%s%s", PNG_PREFIX, value)

	if !enabled {
		link, err := clean(uri)
		if err != nil {
			return true, deny(err)
		}

		return true, attach(src, link)
	}

	if len(uri) < IMAGE_MIN_BYTES {
		link, err := clean(uri)
		if err != nil {
			return true, deny(err)
		}

		return true, attach(src, link)
	}

	link, err := censored(uri, rules, c)
	if err != nil {
		return true, deny(err)
	}

	return true, attach(src, link)
}

func deny(err error) error {
	refused := &refusal{}

	if errors.As(err, &refused) {
		return err
	}

	return &refusal{reason: err.Error()}
}

func attach(src map[string]any, link string) error {
	_, data, ok := strings.Cut(link, ",")
	if !ok {
		return fmt.Errorf("imagem sem dados")
	}

	src["data"] = data
	src["media_type"] = PNG_TYPE

	return nil
}

func address(value string) bool {
	fields := strings.Fields(value)

	if len(fields) < 2 {
		return false
	}

	for _, token := range fields[1:] {
		if capital(token) {
			return true
		}

		if hasDigit(token) {
			return true
		}
	}

	return false
}

func capital(token string) bool {
	for _, c := range token {
		if c >= 'A' {
			if c <= 'Z' {
				return true
			}
		}

		if c >= 'À' {
			if c <= 'Þ' {
				return true
			}
		}
	}

	return false
}

func hasDigit(token string) bool {
	for _, c := range token {
		if c >= '0' {
			if c <= '9' {
				return true
			}
		}
	}

	return false
}

func pis(value string) bool {
	raw := digits(value)

	if len(raw) != 11 {
		return false
	}

	weights := []int{3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0

	for i, w := range weights {
		sum += int(raw[i]-'0') * w
	}

	digit := 11 - sum%11

	if digit >= 10 {
		digit = 0
	}

	return digit == int(raw[10]-'0')
}

func cep(value string) bool {
	raw := digits(value)

	if len(raw) != 8 {
		return false
	}

	if raw[0] != '0' {
		return true
	}

	return raw[1] != '0'
}

func phone(value string) bool {
	raw := digits(value)

	if len(raw) == 12 {
		if !strings.HasPrefix(raw, "55") {
			return false
		}

		raw = raw[2:]
	}

	if len(raw) == 13 {
		if !strings.HasPrefix(raw, "55") {
			return false
		}

		raw = raw[2:]
	}

	if len(raw) == 10 {
		return landline(raw)
	}

	if len(raw) == 11 {
		return mobile(raw)
	}

	return false
}

func mobile(raw string) bool {
	if !area(raw) {
		return false
	}

	return raw[2] == '9'
}

func landline(raw string) bool {
	if !area(raw) {
		return false
	}

	if raw[2] < '2' {
		return false
	}

	return raw[2] <= '5'
}

func area(raw string) bool {
	value := int(raw[0]-'0')*10 + int(raw[1]-'0')

	if value < 11 {
		return false
	}

	return value%10 != 0
}

func digits(raw string) string {
	out := make([]rune, 0, len(raw))

	for _, c := range raw {
		if c < '0' {
			continue
		}

		if c > '9' {
			continue
		}

		out = append(out, c)
	}

	return string(out)
}

func verify(raw string, weights []int) bool {
	sum := 0

	for i, w := range weights {
		sum += int(raw[i]-'0') * w
	}

	mod := sum % 11
	digit := 0

	if mod >= 2 {
		digit = 11 - mod
	}

	return digit == int(raw[len(weights)]-'0')
}

func cpf(value string) bool {
	raw := digits(value)

	if len(raw) != 11 {
		return false
	}

	if !verify(raw, []int{10, 9, 8, 7, 6, 5, 4, 3, 2}) {
		return false
	}

	return verify(raw, []int{11, 10, 9, 8, 7, 6, 5, 4, 3, 2})
}

func cnpj(value string) bool {
	raw := digits(value)

	if len(raw) != 14 {
		return false
	}

	if !verify(raw, []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}) {
		return false
	}

	return verify(raw, []int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2})
}

func luhn(value string) bool {
	raw := digits(value)

	if len(raw) < 13 {
		return false
	}

	if len(raw) > 19 {
		return false
	}

	sum := 0
	double := false

	for i := len(raw) - 1; i >= 0; i-- {
		digit := int(raw[i] - '0')

		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}

		sum += digit
		double = !double
	}

	return sum%10 == 0
}

func tokens(line []byte) (usage, bool) {
	raw := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(line), []byte(DATA_MARKER)))

	p := &payload{}
	if err := json.Unmarshal(raw, p); err != nil {
		return usage{}, false
	}

	if p.Usage != (usage{}) {
		return p.Usage, true
	}

	if p.Message.Usage != (usage{}) {
		return p.Message.Usage, true
	}

	if p.Response.Usage != (usage{}) {
		return p.Response.Usage, true
	}

	return usage{}, false
}

func merge(old *usage, next usage) *usage {
	if old == nil {
		return &next
	}

	if next.PromptTokens == 0 {
		next.PromptTokens = old.PromptTokens
	}

	if next.InputTokens == 0 {
		next.InputTokens = old.InputTokens
	}

	return &next
}

func in(item *usage) string {
	if item == nil {
		return "-"
	}

	return strconv.Itoa(cmp.Or(item.PromptTokens, item.InputTokens))
}

func out(item *usage) string {
	if item == nil {
		return "-"
	}

	return strconv.Itoa(cmp.Or(item.CompletionTokens, item.OutputTokens))
}

func watch(inner io.ReadCloser, state *state, wait time.Duration) *stream {
	u := &stream{inner: inner, state: state, wait: wait}
	u.timer = time.AfterFunc(wait, func() { abort(u) })

	return u
}

func abort(u *stream) {
	log.Printf("WARN: sessao %s sem dados por %s, abortando", u.state.session, u.wait)

	if err := u.inner.Close(); err != nil {
		log.Printf("ERROR: sessao %s: %s", u.state.session, err.Error())
	}
}

func (u *stream) Read(p []byte) (int, error) {
	u.timer.Reset(u.wait)

	n, err := u.inner.Read(p)
	if n > 0 {
		u.scan(p[:n])
	}

	return n, err
}

func (u *stream) Close() error {
	u.timer.Stop()

	return u.inner.Close()
}

func (u *stream) scan(chunk []byte) {
	lines := bytes.Split(append(u.carry, chunk...), []byte(NEWLINE))

	u.carry = append([]byte(nil), lines[len(lines)-1]...)
	if len(u.carry) > USAGE_LINE_MAX {
		u.carry = u.carry[len(u.carry)-USAGE_LINE_MAX:]
	}

	for _, line := range lines[:len(lines)-1] {
		u.parse(line)
	}
}

func (u *stream) parse(line []byte) {
	if bytes.Contains(line, []byte(USAGE_MARKER)) {
		if value, ok := tokens(line); ok {
			u.state.usage = merge(u.state.usage, value)
		}
	}
}

func generate() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("gerar sessao: %w", err)
	}

	return strconv.FormatUint(binary.BigEndian.Uint64(raw), 10), nil
}

func report(res *http.Response) {
	state := stateOf(res.Request.Context())

	raw, err := io.ReadAll(io.LimitReader(res.Body, LOG_BODY_MAX))
	if err != nil {
		log.Printf("ERROR: %d upstream key=%s model=%s %s: %s", res.StatusCode, state.key, state.model, res.Request.URL.Path, err.Error())
		return
	}

	res.Body = reader{
		Reader: io.MultiReader(bytes.NewReader(raw), res.Body),
		Closer: res.Body,
	}

	log.Printf("ERROR: %d upstream key=%s model=%s %s %s: %s", res.StatusCode, state.key, state.model, res.Request.Method, res.Request.URL.Path, collapse(raw))
}

func collapse(raw []byte) string {
	return strings.Join(strings.Fields(string(raw)), " ")
}

func emit(state *state) {
	log.Printf("SESSION %s key=%s model=%s status=%d in=%s out=%s ttfb=%s total=%s", state.session, state.key, state.model, state.status, in(state.usage), out(state.usage), ttfb(state), time.Since(state.start).Round(time.Millisecond))
}

func ttfb(state *state) string {
	if state.header.IsZero() {
		return "-"
	}

	return state.header.Sub(state.start).Round(time.Millisecond).String()
}

func forward(z *ocproxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state := &state{key: key(r), start: time.Now()}
		r = r.WithContext(context.WithValue(r.Context(), tag{}, state))
		defer emit(state)

		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, z.max))
		if err != nil {
			fail(w, r, 413, fmt.Sprintf("Corpo excede o limite de %d bytes", z.max), err.Error())
			return
		}

		if len(raw) != 0 {
			if !json.Valid(raw) {
				fail(w, r, ERROR_STATUS, "Corpo inválido", "o corpo da requisição não é JSON válido")
				return
			}
		}

		p := body(raw)
		state.model = model(p)

		session := p.PromptCacheKey
		if session == "" {
			session, err = generate()
			if err != nil {
				fail(w, r, 500, "Erro interno", err.Error())
				return
			}
		}

		state.session = session

		raw, err = redact(z, raw)
		if err != nil {
			blocked := &refusal{}
			if errors.As(err, &blocked) {
				fail(w, r, ERROR_STATUS, "Imagem bloqueada", blocked.Error())
				return
			}

			fail(w, r, 500, "Erro interno", err.Error())
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.Header.Set(SESSION_HEADER, session)

		z.proxy.ServeHTTP(w, r)
	}
}

func healthz() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		write(w, http.StatusOK, health{Status: "ok"})
	}
}

func fail(w http.ResponseWriter, r *http.Request, code int, message string, details any) {
	state := stateOf(r.Context())
	state.status = code

	log.Printf("ERROR: %d key=%s model=%s %s %s: %s (%v)", code, state.key, state.model, r.Method, r.URL.Path, message, details)
	write(w, code, failure{Code: code, Error: message, Details: details})
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(body); err != nil {
		log.Printf("ERROR: resposta %d: %s", status, err.Error())
	}
}

func main() {
	z, err := new()
	if err != nil {
		log.Fatal(err)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "9093"
	}

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Get("/healthz", healthz())
	r.Handle("/*", forward(z))

	s := &http.Server{
		Addr:              fmt.Sprintf(":%s", port),
		Handler:           r,
		ReadHeaderTimeout: HEADER_TIMEOUT,
		IdleTimeout:       IDLE_TIMEOUT,
	}

	log.Printf("LISTENING %s -> %s", port, z.url)
	if err := s.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func unwrap(res *http.Response, z *ocproxy) io.ReadCloser {
	kind := res.Header.Get("Content-Type")

	if strings.Contains(kind, STREAM_TYPE) {
		return &rewriter{inner: res.Body, vault: z.vault, repl: z.vault.replacer(), args: map[int]*strings.Builder{}, in: make([]byte, CHUNK_SIZE)}
	}

	if !strings.Contains(kind, JSON_TYPE) {
		return res.Body
	}

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return reader{Reader: bytes.NewReader(raw), Closer: res.Body}
	}

	return io.NopCloser(bytes.NewReader(restore(raw, z.vault)))
}

func restore(raw []byte, v *vault) []byte {
	value, err := decode(raw)
	if err != nil {
		return raw
	}

	value = v.tree(value)

	out, err := encode(value)
	if err != nil {
		return raw
	}

	return out
}

func decode(raw []byte) (any, error) {
	value := any(nil)

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("pii: %w", err)
	}

	return value, nil
}

func quote(text string) string {
	raw, err := json.Marshal(text)
	if err != nil {
		return `""`
	}

	return string(raw)
}

func number(value any) int {
	switch item := value.(type) {
	case json.Number:
		slot, err := item.Int64()
		if err != nil {
			return 0
		}

		return int(slot)
	case float64:
		return int(item)
	}

	return 0
}

func (v *vault) load() error {
	if v.store == nil {
		return nil
	}

	rows, err := v.store.db.Query("SELECT mask, blob FROM vault")
	if err != nil {
		return fmt.Errorf("vault load: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		mask := ""
		blob := []byte{}

		if err := rows.Scan(&mask, &blob); err != nil {
			return fmt.Errorf("vault load: %w", err)
		}

		value, err := v.store.open(blob)
		if err != nil {
			continue
		}

		v.items[mask] = value
	}

	return rows.Err()
}

func (v *vault) keep(mask string, value string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if _, ok := v.items[mask]; ok {
		return
	}

	v.items[mask] = value

	if v.store == nil {
		return
	}

	blob, err := v.store.seal(value)
	if err != nil {
		log.Printf("WARN: vault seal: %s", err.Error())
		return
	}

	if _, err := v.store.db.Exec("INSERT OR IGNORE INTO vault(mask, blob, ts) VALUES(?, ?, ?)", mask, blob, time.Now().Unix()); err != nil {
		log.Printf("WARN: vault persist: %s", err.Error())
	}
}

func (v *vault) replacer() *strings.Replacer {
	v.mu.Lock()
	defer v.mu.Unlock()

	if len(v.items) == 0 {
		return nil
	}

	pairs := make([]string, 0, len(v.items)*2)

	for mask, value := range v.items {
		pairs = append(pairs, mask, value)
	}

	return strings.NewReplacer(pairs...)
}

func (v *vault) tree(value any) any {
	repl := v.replacer()

	if repl == nil {
		return value
	}

	return replace(value, repl)
}

func replace(value any, repl *strings.Replacer) any {
	switch item := value.(type) {
	case map[string]any:
		for name, inner := range item {
			item[name] = replace(inner, repl)
		}

		return item
	case []any:
		for i, inner := range item {
			item[i] = replace(inner, repl)
		}

		return item
	case string:
		return repl.Replace(item)
	}

	return value
}

func (w *rewriter) Read(p []byte) (int, error) {
	for len(w.out) == 0 {
		if w.done {
			return 0, w.err
		}

		n, err := w.inner.Read(w.in)
		if n > 0 {
			w.scan(w.in[:n])
		}

		if err != nil {
			w.err = err
			w.finish()
		}
	}

	n := copy(p, w.out)
	w.out = w.out[n:]

	return n, nil
}

func (w *rewriter) Close() error {
	return w.inner.Close()
}

func (w *rewriter) scan(chunk []byte) {
	w.carry = append(w.carry, chunk...)

	for {
		i := bytes.IndexByte(w.carry, '\n')
		if i < 0 {
			return
		}

		line := w.carry[:i]
		w.carry = w.carry[i+1:]

		w.line(line)
	}
}

func (w *rewriter) line(raw []byte) {
	text := strings.TrimSpace(string(raw))

	if strings.HasPrefix(text, EVENT_MARKER) {
		w.name = strings.TrimSpace(strings.TrimPrefix(text, EVENT_MARKER))
		return
	}

	if !strings.HasPrefix(text, DATA_MARKER) {
		w.write(string(raw))
		return
	}

	payload := strings.TrimSpace(strings.TrimPrefix(text, DATA_MARKER))
	if payload == DONE_MARKER {
		w.flush()
		w.head()
		w.write(string(raw))
		return
	}

	w.patch(payload, string(raw))
}

func (w *rewriter) patch(payload string, raw string) {
	value, err := decode([]byte(payload))
	if err != nil {
		w.head()
		w.write(raw)
		return
	}

	body, ok := value.(map[string]any)
	if !ok {
		w.head()
		w.write(raw)
		return
	}

	list, ok := body["choices"].([]any)
	if !ok {
		w.event(body, raw)
		return
	}

	end := false

	for _, entry := range list {
		choice, ok := entry.(map[string]any)
		if !ok {
			continue
		}

		if _, ok := choice["finish_reason"].(string); ok {
			end = true
		}

		delta, ok := choice["delta"].(map[string]any)
		if !ok {
			continue
		}

		content, ok := delta["content"].(string)
		if ok {
			delta["content"] = w.open(content)
		}

		items, ok := delta["tool_calls"].([]any)
		if !ok {
			continue
		}

		w.collect(items)
	}

	if end {
		w.flush()
	}

	out, err := encode(body)
	if err != nil {
		w.head()
		w.write(raw)
		return
	}

	w.head()
	w.write(fmt.Sprintf("%s %s", DATA_MARKER, out))
}

func (w *rewriter) event(body map[string]any, raw string) {
	kind, ok := body["type"].(string)
	if !ok {
		w.head()
		w.write(raw)
		return
	}

	w.events = true

	switch kind {
	case BLOCK_DELTA:
		w.delta(body)

		out, err := encode(body)
		if err != nil {
			w.head()
			w.write(raw)
			return
		}

		w.head()
		w.write(fmt.Sprintf("%s %s", DATA_MARKER, out))
	case BLOCK_STOP:
		w.index = number(body["index"])
		w.flush()
		w.head()
		w.write(raw)
	case MSG_STOP:
		w.flush()
		w.head()
		w.write(raw)
	default:
		w.head()
		w.write(raw)
	}
}

func (w *rewriter) delta(body map[string]any) {
	w.index = number(body["index"])

	inner, ok := body["delta"].(map[string]any)
	if !ok {
		return
	}

	kind, ok := inner["type"].(string)
	if !ok {
		return
	}

	switch kind {
	case TEXT_DELTA:
		text, ok := inner["text"].(string)
		if !ok {
			return
		}

		inner["text"] = w.open(text)
	case JSON_DELTA:
		text, ok := inner["partial_json"].(string)
		if !ok {
			return
		}

		w.keep(body["index"], text)
		inner["partial_json"] = ""
	}
}

func (w *rewriter) head() {
	if w.name == "" {
		return
	}

	w.write(fmt.Sprintf("%s %s", EVENT_MARKER, w.name))
	w.name = ""
}

func (w *rewriter) spill(index int, kind string, name string, value string) {
	chunk := fmt.Sprintf(`{"type":%s,"index":%d,"delta":{"type":%s,%s:%s}}`, quote(BLOCK_DELTA), index, quote(kind), quote(name), quote(value))

	w.write(fmt.Sprintf("%s %s", EVENT_MARKER, BLOCK_DELTA))
	w.write(fmt.Sprintf("%s %s", DATA_MARKER, chunk))
}

func (w *rewriter) collect(items []any) {
	for _, entry := range items {
		call, ok := entry.(map[string]any)
		if !ok {
			continue
		}

		fn, ok := call["function"].(map[string]any)
		if !ok {
			continue
		}

		text, ok := fn["arguments"].(string)
		if !ok {
			continue
		}

		if text == "" {
			continue
		}

		w.keep(call["index"], text)
		fn["arguments"] = ""
	}
}

func (w *rewriter) keep(index any, text string) {
	slot := number(index)

	builder, ok := w.args[slot]
	if !ok {
		builder = &strings.Builder{}
		w.args[slot] = builder
	}

	builder.WriteString(text)
}

func (w *rewriter) replace(value string) string {
	if w.repl == nil {
		return value
	}

	return w.repl.Replace(value)
}

func (w *rewriter) open(value string) string {
	w.text.WriteString(value)

	buffer := w.text.String()
	cut := hold(buffer)

	out := buffer[:cut]
	w.text.Reset()

	if cut < len(buffer) {
		w.text.WriteString(buffer[cut:])
	}

	return w.replace(out)
}

func hold(text string) int {
	i := strings.LastIndex(text, "«")

	if i < 0 {
		return len(text)
	}

	tail := text[i:]

	if len(tail) > MASK_TAIL {
		return len(text)
	}

	if strings.Contains(tail, "»") {
		return len(text)
	}

	return i
}

func (w *rewriter) flush() {
	if w.text.Len() != 0 {
		value := w.replace(w.text.String())
		w.text.Reset()

		if value != "" {
			if w.events {
				w.spill(w.index, TEXT_DELTA, "text", value)
			}

			if !w.events {
				chunk := fmt.Sprintf(`{"choices":[{"index":0,"delta":{"content":%s},"finish_reason":null}]}`, quote(value))
				w.write(fmt.Sprintf("%s %s", DATA_MARKER, chunk))
			}
		}
	}

	if len(w.args) == 0 {
		return
	}

	slots := make([]int, 0, len(w.args))

	for slot := range w.args {
		slots = append(slots, slot)
	}

	sort.Ints(slots)

	for _, slot := range slots {
		text := w.replace(w.args[slot].String())

		if w.events {
			w.spill(slot, JSON_DELTA, "partial_json", text)
			continue
		}

		chunk := fmt.Sprintf(`{"choices":[{"index":%d,"delta":{"tool_calls":[{"index":%d,"function":{"arguments":%s}}]},"finish_reason":null}]}`, slot, slot, quote(text))

		w.write(fmt.Sprintf("%s %s", DATA_MARKER, chunk))
	}

	w.args = map[int]*strings.Builder{}
}

func (w *rewriter) write(line string) {
	w.out = append(w.out, line...)
	w.out = append(w.out, NEWLINE...)
}

func (w *rewriter) finish() {
	if len(w.carry) != 0 {
		w.line(w.carry)
		w.carry = nil
	}

	w.flush()

	w.done = true
}
