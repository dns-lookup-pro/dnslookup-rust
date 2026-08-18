#!/usr/bin/env node
// Builds spec/vectors/wire.json — hex-encoded DNS response packets plus the
// normalized records every implementation must decode them into.
//
//   node spec/tools/build-wire-vectors.mjs
//
// The packets are hand-assembled here rather than captured from the network so
// that the fixtures are deterministic and cover edge cases (compression
// pointers, TC=1, multi-chunk TXT, IPv6 canonicalization) that a live capture
// would not reliably produce.

import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, '..', 'vectors', 'wire.json');

const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, CAA: 257 };

const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n & 0xffff); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

/** Encode a domain name as uncompressed labels. */
function name(n) {
  if (n === '' || n === '.') return Buffer.from([0]);
  const parts = n.replace(/\.$/, '').split('.');
  return Buffer.concat([...parts.map((p) => Buffer.concat([u8(p.length), Buffer.from(p, 'ascii')])), Buffer.from([0])]);
}

/** A compression pointer to `offset`. Offset 12 is always the question name. */
const ptr = (offset) => u16(0xc000 | offset);

/** Labels followed by a pointer — exercises mid-name compression. */
const namePtr = (labels, offset) =>
  Buffer.concat([...labels.map((p) => Buffer.concat([u8(p.length), Buffer.from(p, 'ascii')])), ptr(offset)]);

const ipv4 = (s) => Buffer.from(s.split('.').map(Number));

function ipv6(groups) {
  const b = Buffer.alloc(16);
  groups.forEach((g, i) => b.writeUInt16BE(g, i * 2));
  return b;
}

/** TXT rdata: a sequence of length-prefixed character-strings, 255 bytes each at most. */
const txt = (...chunks) =>
  Buffer.concat(chunks.map((c) => {
    const buf = Buffer.from(c, 'utf8');

    if (buf.length > 255) {
      throw new Error(`TXT chunk is ${buf.length} bytes; a character-string holds at most 255`);
    }

    return Buffer.concat([u8(buf.length), buf]);
  }));

const caa = (flags, tag, value) =>
  Buffer.concat([u8(flags), u8(tag.length), Buffer.from(tag, 'ascii'), Buffer.from(value, 'utf8')]);

/** One resource record. `owner` may be a Buffer (pointer) or a string. */
function rr(owner, type, ttl, rdata) {
  const nameBuf = Buffer.isBuffer(owner) ? owner : name(owner);
  return Buffer.concat([nameBuf, u16(TYPE[type]), u16(1), u32(ttl), u16(rdata.length), rdata]);
}

/**
 * Assemble a full response packet.
 * flags: standard response, recursion desired + available, given rcode.
 */
function packet({ id = 0x1234, qname, qtype, rcode = 0, tc = false, aa = false, answers = [], authority = [] }) {
  const flags = 0x8000 | (aa ? 0x0400 : 0) | (tc ? 0x0200 : 0) | 0x0100 | 0x0080 | (rcode & 0x0f);
  return Buffer.concat([
    u16(id), u16(flags), u16(1), u16(answers.length), u16(authority.length), u16(0),
    name(qname), u16(TYPE[qtype]), u16(1),
    ...answers, ...authority,
  ]);
}

const Q = ptr(12); // owner name == question name

const cases = [];
const add = (c) => cases.push(c);

// ---------------------------------------------------------------- A

add({
  id: 'a-basic',
  description: 'Two A records for the question name, owner names as compression pointers.',
  query: { name: 'example.com', type: 'A' },
  packet: packet({
    qname: 'example.com', qtype: 'A',
    answers: [rr(Q, 'A', 300, ipv4('93.184.216.34')), rr(Q, 'A', 300, ipv4('93.184.215.14'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'A', name: 'example.com', ttl: 300, value: '93.184.216.34', address: '93.184.216.34' },
      { type: 'A', name: 'example.com', ttl: 300, value: '93.184.215.14', address: '93.184.215.14' },
    ],
  },
});

add({
  id: 'a-uppercase-owner',
  description: 'Owner name arrives uppercase on the wire and must be lowercased.',
  query: { name: 'example.com', type: 'A' },
  packet: packet({
    qname: 'example.com', qtype: 'A',
    answers: [rr('EXAMPLE.COM', 'A', 60, ipv4('1.2.3.4'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'A', name: 'example.com', ttl: 60, value: '1.2.3.4', address: '1.2.3.4' }],
  },
});

add({
  id: 'a-ttl-zero',
  description: 'A TTL of 0 is a real value and must not be normalized to null.',
  query: { name: 'nocache.example.com', type: 'A' },
  packet: packet({
    qname: 'nocache.example.com', qtype: 'A',
    answers: [rr(Q, 'A', 0, ipv4('10.0.0.1'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'A', name: 'nocache.example.com', ttl: 0, value: '10.0.0.1', address: '10.0.0.1' }],
  },
});

add({
  id: 'a-large-ttl',
  description: 'TTL near the 32-bit boundary must not overflow to a negative number.',
  query: { name: 'longttl.example.com', type: 'A' },
  packet: packet({
    qname: 'longttl.example.com', qtype: 'A',
    answers: [rr(Q, 'A', 2147483647, ipv4('10.0.0.2'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'A', name: 'longttl.example.com', ttl: 2147483647, value: '10.0.0.2', address: '10.0.0.2' }],
  },
});

// ---------------------------------------------------------------- AAAA

add({
  id: 'aaaa-compressible',
  description: 'AAAA with a run of zero groups must be emitted in RFC 5952 canonical form.',
  query: { name: 'one.one.one.one', type: 'AAAA' },
  packet: packet({
    qname: 'one.one.one.one', qtype: 'AAAA',
    answers: [rr(Q, 'AAAA', 120, ipv6([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'AAAA', name: 'one.one.one.one', ttl: 120, value: '2606:4700:4700::1111', address: '2606:4700:4700::1111' }],
  },
});

add({
  id: 'aaaa-tie-leftmost',
  description: 'Two equal-length zero runs: the leftmost is compressed, the other is written out.',
  query: { name: 'tie.example.com', type: 'AAAA' },
  packet: packet({
    qname: 'tie.example.com', qtype: 'AAAA',
    answers: [rr(Q, 'AAAA', 300, ipv6([0x2001, 0, 0, 1, 0, 0, 0x1234, 1]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'AAAA', name: 'tie.example.com', ttl: 300, value: '2001::1:0:0:1234:1', address: '2001::1:0:0:1234:1' }],
  },
});

add({
  id: 'aaaa-single-zero-group',
  description: 'A single zero group is written as 0, never compressed to ::.',
  query: { name: 'single.example.com', type: 'AAAA' },
  packet: packet({
    qname: 'single.example.com', qtype: 'AAAA',
    answers: [rr(Q, 'AAAA', 300, ipv6([0x2001, 0xdb8, 0, 1, 2, 3, 4, 5]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'AAAA', name: 'single.example.com', ttl: 300, value: '2001:db8:0:1:2:3:4:5', address: '2001:db8:0:1:2:3:4:5' }],
  },
});

add({
  id: 'aaaa-loopback',
  description: 'All-zero groups except the last compress to ::1.',
  query: { name: 'lo.example.com', type: 'AAAA' },
  packet: packet({
    qname: 'lo.example.com', qtype: 'AAAA',
    answers: [rr(Q, 'AAAA', 300, ipv6([0, 0, 0, 0, 0, 0, 0, 1]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'AAAA', name: 'lo.example.com', ttl: 300, value: '::1', address: '::1' }],
  },
});

// ---------------------------------------------------------------- CNAME chain

add({
  id: 'cname-chain',
  description: 'A query answered through a CNAME returns both records, in wire order.',
  query: { name: 'www.example.com', type: 'A' },
  packet: packet({
    qname: 'www.example.com', qtype: 'A',
    answers: [
      rr(Q, 'CNAME', 3600, name('example.com')),
      rr('example.com', 'A', 300, ipv4('93.184.216.34')),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'CNAME', name: 'www.example.com', ttl: 3600, value: 'example.com', target: 'example.com' },
      { type: 'A', name: 'example.com', ttl: 300, value: '93.184.216.34', address: '93.184.216.34' },
    ],
  },
});

// ---------------------------------------------------------------- MX

add({
  id: 'mx-unsorted',
  description: 'MX answers arrive out of priority order; targets use mid-rdata compression pointers.',
  query: { name: 'example.com', type: 'MX' },
  packet: packet({
    qname: 'example.com', qtype: 'MX',
    answers: [
      rr(Q, 'MX', 300, Buffer.concat([u16(20), namePtr(['alt1', 'aspmx', 'l', 'google'], 12)])),
      rr(Q, 'MX', 300, Buffer.concat([u16(10), namePtr(['aspmx', 'l', 'google'], 12)])),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'MX', name: 'example.com', ttl: 300, value: '20 alt1.aspmx.l.google.example.com', priority: 20, target: 'alt1.aspmx.l.google.example.com' },
      { type: 'MX', name: 'example.com', ttl: 300, value: '10 aspmx.l.google.example.com', priority: 10, target: 'aspmx.l.google.example.com' },
    ],
    sorted_mx: [
      { priority: 10, target: 'aspmx.l.google.example.com' },
      { priority: 20, target: 'alt1.aspmx.l.google.example.com' },
    ],
  },
});

add({
  id: 'mx-null',
  description: 'RFC 7505 null MX: priority 0 and the root as target.',
  query: { name: 'nomail.example.com', type: 'MX' },
  packet: packet({
    qname: 'nomail.example.com', qtype: 'MX',
    answers: [rr(Q, 'MX', 3600, Buffer.concat([u16(0), name('')]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'MX', name: 'nomail.example.com', ttl: 3600, value: '0 .', priority: 0, target: '' }],
  },
});

add({
  id: 'mx-equal-priority',
  description: 'Equal priorities are broken by target name, ascending.',
  query: { name: 'example.com', type: 'MX' },
  packet: packet({
    qname: 'example.com', qtype: 'MX',
    answers: [
      rr(Q, 'MX', 300, Buffer.concat([u16(10), name('mx2.example.net')])),
      rr(Q, 'MX', 300, Buffer.concat([u16(10), name('mx1.example.net')])),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'MX', name: 'example.com', ttl: 300, value: '10 mx2.example.net', priority: 10, target: 'mx2.example.net' },
      { type: 'MX', name: 'example.com', ttl: 300, value: '10 mx1.example.net', priority: 10, target: 'mx1.example.net' },
    ],
    sorted_mx: [
      { priority: 10, target: 'mx1.example.net' },
      { priority: 10, target: 'mx2.example.net' },
    ],
  },
});

// ---------------------------------------------------------------- TXT

add({
  id: 'txt-single-chunk',
  description: 'A short TXT record is one character-string.',
  query: { name: 'example.com', type: 'TXT' },
  packet: packet({
    qname: 'example.com', qtype: 'TXT',
    answers: [rr(Q, 'TXT', 300, txt('v=spf1 include:_spf.example.net ~all'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{
      type: 'TXT', name: 'example.com', ttl: 300,
      value: 'v=spf1 include:_spf.example.net ~all',
      text: 'v=spf1 include:_spf.example.net ~all',
      chunks: ['v=spf1 include:_spf.example.net ~all'],
    }],
  },
});

add({
  id: 'txt-multi-chunk',
  description: 'A long TXT record split across character-strings joins with no separator.',
  query: { name: 'long.example.com', type: 'TXT' },
  packet: packet({
    qname: 'long.example.com', qtype: 'TXT',
    answers: [rr(Q, 'TXT', 300, txt('v=DKIM1; k=rsa; p=' + 'A'.repeat(237), 'B'.repeat(120)))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{
      type: 'TXT', name: 'long.example.com', ttl: 300,
      value: 'v=DKIM1; k=rsa; p=' + 'A'.repeat(237) + 'B'.repeat(120),
      text: 'v=DKIM1; k=rsa; p=' + 'A'.repeat(237) + 'B'.repeat(120),
      chunks: ['v=DKIM1; k=rsa; p=' + 'A'.repeat(237), 'B'.repeat(120)],
    }],
  },
});

add({
  id: 'txt-empty-chunk',
  description: 'A zero-length character-string is preserved as an empty chunk.',
  query: { name: 'empty.example.com', type: 'TXT' },
  packet: packet({
    qname: 'empty.example.com', qtype: 'TXT',
    answers: [rr(Q, 'TXT', 300, txt(''))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'TXT', name: 'empty.example.com', ttl: 300, value: '', text: '', chunks: [''] }],
  },
});

add({
  id: 'txt-utf8',
  description: 'Non-ASCII TXT payloads decode as UTF-8.',
  query: { name: 'utf8.example.com', type: 'TXT' },
  packet: packet({
    qname: 'utf8.example.com', qtype: 'TXT',
    answers: [rr(Q, 'TXT', 300, txt('日本語テキスト'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'TXT', name: 'utf8.example.com', ttl: 300, value: '日本語テキスト', text: '日本語テキスト', chunks: ['日本語テキスト'] }],
  },
});

// ---------------------------------------------------------------- NS

add({
  id: 'ns-basic',
  description: 'NS answers keep wire order in records; nameservers() sorts them.',
  query: { name: 'example.com', type: 'NS' },
  packet: packet({
    qname: 'example.com', qtype: 'NS',
    answers: [
      rr(Q, 'NS', 86400, name('b.iana-servers.net')),
      rr(Q, 'NS', 86400, name('a.iana-servers.net')),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'NS', name: 'example.com', ttl: 86400, value: 'b.iana-servers.net', target: 'b.iana-servers.net' },
      { type: 'NS', name: 'example.com', ttl: 86400, value: 'a.iana-servers.net', target: 'a.iana-servers.net' },
    ],
    nameservers: ['a.iana-servers.net', 'b.iana-servers.net'],
  },
});

// ---------------------------------------------------------------- SOA

add({
  id: 'soa-basic',
  description: 'SOA fields are exposed individually and rname stays in DNS form.',
  query: { name: 'example.com', type: 'SOA' },
  packet: packet({
    qname: 'example.com', qtype: 'SOA',
    answers: [rr(Q, 'SOA', 3600, Buffer.concat([
      name('ns.icann.org'), name('noc.dns.icann.org'),
      u32(2022091303), u32(7200), u32(3600), u32(1209600), u32(3600),
    ]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{
      type: 'SOA', name: 'example.com', ttl: 3600,
      value: 'ns.icann.org noc.dns.icann.org 2022091303 7200 3600 1209600 3600',
      mname: 'ns.icann.org', rname: 'noc.dns.icann.org',
      serial: 2022091303, refresh: 7200, retry: 3600, expire: 1209600, minimum: 3600,
    }],
  },
});

add({
  id: 'soa-serial-high',
  description: 'A serial above 2^31 must be read as an unsigned 32-bit integer.',
  query: { name: 'big.example.com', type: 'SOA' },
  packet: packet({
    qname: 'big.example.com', qtype: 'SOA',
    answers: [rr(Q, 'SOA', 3600, Buffer.concat([
      name('ns1.example.com'), name('hostmaster.example.com'),
      u32(4294967295), u32(7200), u32(3600), u32(1209600), u32(300),
    ]))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{
      type: 'SOA', name: 'big.example.com', ttl: 3600,
      value: 'ns1.example.com hostmaster.example.com 4294967295 7200 3600 1209600 300',
      mname: 'ns1.example.com', rname: 'hostmaster.example.com',
      serial: 4294967295, refresh: 7200, retry: 3600, expire: 1209600, minimum: 300,
    }],
  },
});

// ---------------------------------------------------------------- SRV

add({
  id: 'srv-sorting',
  description: 'SRV sorts by priority asc, then weight desc, then target asc.',
  query: { name: '_sip._tcp.example.com', type: 'SRV' },
  packet: packet({
    qname: '_sip._tcp.example.com', qtype: 'SRV',
    answers: [
      rr(Q, 'SRV', 300, Buffer.concat([u16(10), u16(20), u16(5060), name('b.sip.example.com')])),
      rr(Q, 'SRV', 300, Buffer.concat([u16(10), u16(60), u16(5060), name('a.sip.example.com')])),
      rr(Q, 'SRV', 300, Buffer.concat([u16(5), u16(0), u16(5061), name('c.sip.example.com')])),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'SRV', name: '_sip._tcp.example.com', ttl: 300, value: '10 20 5060 b.sip.example.com', priority: 10, weight: 20, port: 5060, target: 'b.sip.example.com' },
      { type: 'SRV', name: '_sip._tcp.example.com', ttl: 300, value: '10 60 5060 a.sip.example.com', priority: 10, weight: 60, port: 5060, target: 'a.sip.example.com' },
      { type: 'SRV', name: '_sip._tcp.example.com', ttl: 300, value: '5 0 5061 c.sip.example.com', priority: 5, weight: 0, port: 5061, target: 'c.sip.example.com' },
    ],
    sorted_srv: [
      '5 0 5061 c.sip.example.com',
      '10 60 5060 a.sip.example.com',
      '10 20 5060 b.sip.example.com',
    ],
  },
});

// ---------------------------------------------------------------- CAA

add({
  id: 'caa-basic',
  description: 'CAA exposes flags/tag/caa_value; the tag is lowercased and the value quoted.',
  query: { name: 'example.com', type: 'CAA' },
  packet: packet({
    qname: 'example.com', qtype: 'CAA',
    answers: [
      rr(Q, 'CAA', 300, caa(0, 'issue', 'letsencrypt.org')),
      rr(Q, 'CAA', 300, caa(128, 'IODEF', 'mailto:security@example.com')),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'CAA', name: 'example.com', ttl: 300, value: '0 issue "letsencrypt.org"', flags: 0, tag: 'issue', caa_value: 'letsencrypt.org' },
      { type: 'CAA', name: 'example.com', ttl: 300, value: '128 iodef "mailto:security@example.com"', flags: 128, tag: 'iodef', caa_value: 'mailto:security@example.com' },
    ],
  },
});

add({
  id: 'caa-quoted-value',
  description: 'Quotes and backslashes inside a CAA value are escaped in the presentation form.',
  query: { name: 'quoted.example.com', type: 'CAA' },
  packet: packet({
    qname: 'quoted.example.com', qtype: 'CAA',
    answers: [rr(Q, 'CAA', 300, caa(0, 'issue', 'ca.example.net; account="a\\b"'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{
      type: 'CAA', name: 'quoted.example.com', ttl: 300,
      value: '0 issue "ca.example.net; account=\\"a\\\\b\\""',
      flags: 0, tag: 'issue', caa_value: 'ca.example.net; account="a\\b"',
    }],
  },
});

// ---------------------------------------------------------------- PTR

add({
  id: 'ptr-ipv4',
  description: 'PTR for an IPv4 ARPA name.',
  query: { name: '8.8.8.8.in-addr.arpa', type: 'PTR' },
  packet: packet({
    qname: '8.8.8.8.in-addr.arpa', qtype: 'PTR',
    answers: [rr(Q, 'PTR', 86400, name('dns.google'))],
  }),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'PTR', name: '8.8.8.8.in-addr.arpa', ttl: 86400, value: 'dns.google', target: 'dns.google' }],
    reverse: { hostname: 'dns.google', hostnames: ['dns.google'], ttl: 86400 },
  },
});

add({
  id: 'ptr-multiple',
  description: 'Several PTR records: hostnames sort ascending and ttl is the smallest.',
  query: { name: '1.0.0.127.in-addr.arpa', type: 'PTR' },
  packet: packet({
    qname: '1.0.0.127.in-addr.arpa', qtype: 'PTR',
    answers: [
      rr(Q, 'PTR', 3600, name('zeta.example.com')),
      rr(Q, 'PTR', 600, name('alpha.example.com')),
    ],
  }),
  expect: {
    status: 'NOERROR',
    records: [
      { type: 'PTR', name: '1.0.0.127.in-addr.arpa', ttl: 3600, value: 'zeta.example.com', target: 'zeta.example.com' },
      { type: 'PTR', name: '1.0.0.127.in-addr.arpa', ttl: 600, value: 'alpha.example.com', target: 'alpha.example.com' },
    ],
    reverse: { hostname: 'alpha.example.com', hostnames: ['alpha.example.com', 'zeta.example.com'], ttl: 600 },
  },
});

// ---------------------------------------------------------------- statuses

add({
  id: 'nxdomain',
  description: 'RCODE 3 with a SOA in the authority section — the SOA is not a record.',
  query: { name: 'does-not-exist.example.com', type: 'A' },
  packet: packet({
    qname: 'does-not-exist.example.com', qtype: 'A', rcode: 3, aa: true,
    authority: [rr('example.com', 'SOA', 3600, Buffer.concat([
      name('ns.icann.org'), name('noc.dns.icann.org'),
      u32(2022091303), u32(7200), u32(3600), u32(1209600), u32(3600),
    ]))],
  }),
  expect: { status: 'NXDOMAIN', records: [], error: 'NxDomain' },
});

add({
  id: 'nodata',
  description: 'NOERROR with no answers is not an error — it is an empty response.',
  query: { name: 'example.com', type: 'MX' },
  packet: packet({
    qname: 'example.com', qtype: 'MX', aa: true,
    authority: [rr('example.com', 'SOA', 3600, Buffer.concat([
      name('ns.icann.org'), name('noc.dns.icann.org'),
      u32(2022091303), u32(7200), u32(3600), u32(1209600), u32(3600),
    ]))],
  }),
  expect: { status: 'NOERROR', records: [] },
});

add({
  id: 'servfail',
  description: 'RCODE 2 maps to the ServFail error.',
  query: { name: 'broken.example.com', type: 'A' },
  packet: packet({ qname: 'broken.example.com', qtype: 'A', rcode: 2 }),
  expect: { status: 'SERVFAIL', records: [], error: 'ServFail' },
});

add({
  id: 'refused',
  description: 'RCODE 5 maps to ResolverFailure.',
  query: { name: 'refused.example.com', type: 'A' },
  packet: packet({ qname: 'refused.example.com', qtype: 'A', rcode: 5 }),
  expect: { status: 'REFUSED', records: [], error: 'ResolverFailure' },
});

add({
  id: 'formerr',
  description: 'RCODE 1 maps to ResolverFailure.',
  query: { name: 'formerr.example.com', type: 'A' },
  packet: packet({ qname: 'formerr.example.com', qtype: 'A', rcode: 1 }),
  expect: { status: 'FORMERR', records: [], error: 'ResolverFailure' },
});

add({
  id: 'notimp',
  description: 'RCODE 4 maps to ResolverFailure.',
  query: { name: 'notimp.example.com', type: 'A' },
  packet: packet({ qname: 'notimp.example.com', qtype: 'A', rcode: 4 }),
  expect: { status: 'NOTIMP', records: [], error: 'ResolverFailure' },
});

add({
  id: 'truncated',
  description: 'TC=1 must trigger a TCP retry rather than being decoded as a final answer.',
  query: { name: 'big.example.com', type: 'TXT' },
  packet: packet({
    qname: 'big.example.com', qtype: 'TXT', tc: true,
    answers: [rr(Q, 'TXT', 300, txt('partial'))],
  }),
  expect: { status: 'NOERROR', truncated: true },
});

// ---------------------------------------------------------------- malformed

add({
  id: 'unknown-type-skipped',
  description: 'An answer of a type outside the v1 set is skipped, not fatal.',
  query: { name: 'example.com', type: 'A' },
  packet: (() => {
    // type 99 (SPF, obsolete) followed by a normal A record
    const unknown = Buffer.concat([Q, u16(99), u16(1), u32(300), u16(4), Buffer.from('test', 'ascii')]);
    return packet({
      qname: 'example.com', qtype: 'A',
      answers: [unknown, rr(Q, 'A', 300, ipv4('93.184.216.34'))],
    });
  })(),
  expect: {
    status: 'NOERROR',
    records: [{ type: 'A', name: 'example.com', ttl: 300, value: '93.184.216.34', address: '93.184.216.34' }],
  },
});

add({
  id: 'question-mismatch',
  description: 'A reply whose question section does not match must be discarded.',
  query: { name: 'example.com', type: 'A' },
  packet: packet({
    qname: 'elsewhere.example.com', qtype: 'A',
    answers: [rr(Q, 'A', 300, ipv4('6.6.6.6'))],
  }),
  expect: { discard: true, error: 'ResolverFailure' },
});

add({
  id: 'id-mismatch',
  description: 'A reply whose transaction ID does not match must be discarded.',
  query: { name: 'example.com', type: 'A', id: 0x1234 },
  packet: packet({
    id: 0x4321, qname: 'example.com', qtype: 'A',
    answers: [rr(Q, 'A', 300, ipv4('6.6.6.6'))],
  }),
  expect: { discard: true, error: 'ResolverFailure' },
});

add({
  id: 'truncated-packet',
  description: 'A packet that ends mid-record is a ResolverFailure, not a partial answer.',
  query: { name: 'example.com', type: 'A' },
  packet: packet({
    qname: 'example.com', qtype: 'A',
    answers: [rr(Q, 'A', 300, ipv4('1.2.3.4'))],
  }).subarray(0, 34),
  expect: { malformed: true, error: 'ResolverFailure' },
});

add({
  id: 'compression-loop',
  description: 'A name whose pointer loops back on itself must be rejected, not looped on.',
  query: { name: 'example.com', type: 'A' },
  packet: (() => {
    const head = Buffer.concat([
      u16(0x1234), u16(0x8180), u16(1), u16(1), u16(0), u16(0),
      name('example.com'), u16(1), u16(1),
    ]);
    // owner name is a pointer to itself
    const loopAt = head.length;
    return Buffer.concat([head, ptr(loopAt), u16(1), u16(1), u32(300), u16(4), ipv4('1.2.3.4')]);
  })(),
  expect: { malformed: true, error: 'ResolverFailure' },
});

// ---------------------------------------------------------------- emit

const out = {
  version: 1,
  description:
    'Hex-encoded DNS response packets and the normalized records every DNS Lookup Pro ' +
    'implementation must decode them into. See SPEC.md §5 and §9. Generated by ' +
    'spec/tools/build-wire-vectors.mjs — edit the generator, not this file.',
  query_id: 4660,
  cases: cases.map(({ packet: p, ...rest }) => ({ ...rest, response_hex: p.toString('hex') })),
};

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${OUT} (${out.cases.length} cases)`);
