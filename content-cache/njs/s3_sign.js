// Copyright 2026 Canonical Ltd.
// See LICENSE file for licensing details.

// Sign content-cache requests to an S3 backend (AWS Signature Version 4) with
// nginx-s3-gateway's awssig4.js, vendored next to this file.
//
// Each S3 site's location sets $s3_bucket, $s3_region, $s3_host and (from the site's
// credentials include file) $s3_access_key and $s3_secret_key, base64-encoded. The http
// block declares:
//   js_set $s3_uri  s3_sign.uri;   - "/<bucket><encoded path>", used by proxy_pass and the cache key
//   js_set $s3_auth s3_sign.auth;  - the Authorization header; also sets the two variables below
//   js_var $s3_date;               - the x-amz-date header
//   js_var $s3_payload_hash;       - the x-amz-content-sha256 header
// $s3_auth is only evaluated when nginx builds a request to the backend, so cache hits are
// never signed. Only path-style addressing is supported.

import awssig4 from "awssig4.js";

function _isUnreserved(byte) {
    return (byte >= 0x41 && byte <= 0x5a) || // A-Z
        (byte >= 0x61 && byte <= 0x7a) ||    // a-z
        (byte >= 0x30 && byte <= 0x39) ||    // 0-9
        byte === 0x2d || byte === 0x2e || byte === 0x5f || byte === 0x7e || // - . _ ~
        byte === 0x2f;                       // "/" separates path segments
}

// S3 canonical URI encoding of the raw path bytes: every byte except A-Z a-z 0-9 - . _ ~
// and / is percent-encoded with upper-case hex. The same string is signed and sent.
function _encodePath(bytes) {
    let encoded = "";
    for (let i = 0; i < bytes.length; i++) {
        const byte = bytes[i];
        if (_isUnreserved(byte)) {
            encoded += String.fromCharCode(byte);
        } else {
            encoded += "%" + (byte < 16 ? "0" : "") + byte.toString(16).toUpperCase();
        }
    }
    return encoded;
}

function _decode(value) {
    return Buffer.from(value, "base64").toString();
}

// $uri is already decoded and normalized by nginx ("/a/../b" becomes "/b"; paths climbing
// above "/" are rejected), and the client's query string is never forwarded, so requests
// stay inside the configured bucket.
function uri(r) {
    return "/" + r.variables.s3_bucket + _encodePath(r.rawVariables.uri);
}

function auth(r) {
    const signed = awssig4.signRequestV4(
        r,
        new Date(),
        r.variables.s3_region,
        "s3",
        // nginx turns HEAD into GET towards the backend when caching
        // (proxy_cache_convert_head is on by default), so requests are always signed as GET.
        "GET",
        r.variables.s3_uri,
        "",
        r.variables.s3_host,
        "",
        {
            accessKeyId: _decode(r.variables.s3_access_key),
            secretAccessKey: _decode(r.variables.s3_secret_key),
            sessionToken: "",
        }
    );
    r.variables.s3_date = signed.amzDatetime;
    r.variables.s3_payload_hash = signed.payloadHash;
    return signed.authHeader;
}

export default { uri, auth };
