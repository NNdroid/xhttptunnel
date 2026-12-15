package tunnel

// This file is the single source of truth for every header the tunnel protocol
// reads or writes. Each field is a named constant so a rename touches one
// place, and the protocolHeaders registry below is what the fallback scrubber
// and its completeness test both iterate — a header added to the protocol
// without being classified here is caught by the test instead of silently
// leaking to a disguise site.
//
// The names are deliberately neutral. Nothing under X-HTTP-Tunnel- is left:
// that prefix is what identifies a hop as this protocol, so every header was
// renamed away from it. The chosen names are also outside nginx's
// proxy_hide_header default list (Date, Server, X-Pad, X-Accel-*), so no
// reverse proxy strips them, and they avoid the headers a real CDN or proxy
// generates or rewrites (X-Forwarded-*, X-Request-Id, CF-*, X-Cache-*), so a
// middlebox does not collide with them. X-Offset is the exception that started
// the rename: it was already outside the namespace to dodge the nginx list.
//
// Renaming these is a wire-format change with no negotiation fallback: the
// version header itself (X-Ver, formerly X-XHTTP-Proto) is one of them, so an
// old client and a new server cannot even agree on what the other speaks. A
// mixed deployment fails closed (HTTP 407, no signature found) rather than
// corrupting — upgrade both ends together.

// AuthNonceHeader carries a 32-hex-char nonce, fresh for every request. It is
// the anti-replay credential: a captured request cannot be replayed because the
// nonce is single-use inside the replay window.
const AuthNonceHeader = "X-Req-Id"

// AuthMACHeader carries the hex HMAC-SHA256 of the signed auth message under
// the pre-shared key.
const AuthMACHeader = "X-Req-Sig"

// AuthBodyMACHeader carries the hex HMAC-SHA256 of a request body, binding the
// bytes into the signature so a hop that rewrites them is refused.
const AuthBodyMACHeader = "X-Body-Sig"

// AuthRespMACHeader carries the hex HMAC-SHA256 of a response: its masked
// counters and a digest of its body, keyed to the nonce of the request that
// asked for it. It is response-only and never rides a forwarded request.
const AuthRespMACHeader = "X-Resp-Sig"

// BwHeader carries the receiver-side ingest ceiling, in bytes/s, for the
// bandwidth exchange. The peer applies it as its own send rate.
const BwHeader = "X-Ingest"

// CapsHeader lists the extensions a server implements. The client reads it to
// tell a capability-supporting server from an older one.
const CapsHeader = "X-Features"

// PadHeader carries the byte count of a poll body's leading pad. It is sent on
// requests and responses alike, travels masked, and is bound into the
// signature. Deliberately outside the old X-HTTP-Tunnel- namespace: nginx
// hides the old X-Pad name by default, and this name carries no protocol hint.
const PadHeader = "X-Offset"

// PollTimeoutHeader tells the client how long this server parks an idle poll,
// in seconds. It is a hint, not a credential. Response-only.
const PollTimeoutHeader = "X-Wait"

// ProtoHeader advertises the wire-protocol generation a request speaks and is
// echoed by the server in every response. Renaming this alongside the other
// headers is what makes the camouflage a hard cutover: two builds cannot
// negotiate through a header neither one calls by the same name.
const ProtoHeader = "X-Ver"

// TargetHeader names the internal address a client is dialing through.
const TargetHeader = "X-Route"

// NetworkHeader names the network protocol for the dial (tcp/udp/tcp+udp).
const NetworkHeader = "X-Net"

// SessionIDHeader carries the session identifier binding a request to a
// virtual connection.
const SessionIDHeader = "X-Trace"

// SeqHeader carries the uplink (client-to-server) sequence number.
const SeqHeader = "X-Pos"

// AckHeader carries the downlink (server-to-client) acknowledgement sequence
// number.
const AckHeader = "X-Cursor"

// RetryHeader marks a re-sent poll on a recovered link ("1").
const RetryHeader = "X-Retries"

// DownstreamHeader marks the streaming downlink request ("1").
const DownstreamHeader = "X-Mode"

// StreamResumeHeader marks a resumed streaming uplink ("1").
const StreamResumeHeader = "X-Resume"

// StreamProbeWindowHeader carries the client's hello-frame wait window, in
// seconds (1-60).
const StreamProbeWindowHeader = "X-Probe"

// DownstreamAcceptedHeader confirms the server accepted a streaming downlink
// ("1"). Response-only.
const DownstreamAcceptedHeader = "X-Mode-Accepted"

// StreamUplinkSyncHeader confirms the server has the uplink stream in sync
// ("1"). Response-only.
const StreamUplinkSyncHeader = "X-Sync"

// SessionCreatedHeader confirms the server created a new session ("1").
// Response-only.
const SessionCreatedHeader = "X-Fresh"

// SessionConfigAnswerHeader and SessionConfigAnswerMACHeader are returned by
// the authenticated pre-session negotiation exchange. Requests reuse the
// existing X-Ingest slot for compact offer/confirmation proofs, preserving
// compatibility with older fallback scrubbers.
const SessionConfigAnswerHeader = "X-Session-Answer"
const SessionConfigAnswerMACHeader = "X-Session-Answer-Sig"

// protocolHeaders is every header this protocol reads or writes. It is the
// registry the fallback scrubber and its completeness test iterate, so a
// header added here without being classified is caught rather than leaked.
var protocolHeaders = []string{
	AuthNonceHeader,
	AuthMACHeader,
	AuthBodyMACHeader,
	AuthRespMACHeader,
	BwHeader,
	CapsHeader,
	PadHeader,
	PollTimeoutHeader,
	ProtoHeader,
	TargetHeader,
	NetworkHeader,
	SessionIDHeader,
	SeqHeader,
	AckHeader,
	RetryHeader,
	DownstreamHeader,
	StreamResumeHeader,
	StreamProbeWindowHeader,
	DownstreamAcceptedHeader,
	StreamUplinkSyncHeader,
	SessionCreatedHeader,
	SessionConfigAnswerHeader,
	SessionConfigAnswerMACHeader,
	v6StreamOpenHeader,
}

// responseOnlyHeaders are the protocol headers the server sends and the client
// reads, which never ride a request the origin forwards to a disguise site.
// They are excluded from the scrub list; the completeness test accounts for
// them explicitly so a header is never silently unscoped.
var responseOnlyHeaders = []string{
	AuthRespMACHeader,
	PollTimeoutHeader,
	DownstreamAcceptedHeader,
	StreamUplinkSyncHeader,
	SessionCreatedHeader,
}

// saltParam is the URL query parameter carrying the per-request encrypted v6
// routing capsule.
const saltParam = "s"
