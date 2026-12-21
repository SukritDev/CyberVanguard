import dns from 'node:dns';
import tls from 'node:tls';
import {
  formatDomainAge,
  getRegistrableDomain,
  isPrivateOrReservedIp,
  validateAndNormalizeUrl,
} from '../src/lib/security.ts';
import { analyzeUrlLexical } from '../src/lib/heuristics.ts';
import type {
  DnsTelemetry,
  RdapTelemetry,
  RedirectHop,
  RedirectTelemetry,
  TechnicalTelemetry,
  TlsTelemetry,
} from '../src/types.ts';

const CHECK_TIMEOUT_MS = 4800;

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

async function inspectDns(hostname: string): Promise<DnsTelemetry> {
  const started = Date.now();
  try {
    const [lookupAll, v4Res, v6Res] = await withTimeout(
      Promise.allSettled([
        dns.promises.lookup(hostname, { all: true }),
        dns.promises.resolve4(hostname),
        dns.promises.resolve6(hostname),
      ]),
      CHECK_TIMEOUT_MS,
      'DNS lookup'
    );

    const v4 = new Set<string>();
    const v6 = new Set<string>();

    if (lookupAll.status === 'fulfilled') {
      for (const entry of lookupAll.value) {
        if (entry.family === 6) v6.add(entry.address);
        else v4.add(entry.address);
      }
    }
    if (v4Res.status === 'fulfilled') {
      for (const addr of v4Res.value) v4.add(addr);
    }
    if (v6Res.status === 'fulfilled') {
      for (const addr of v6Res.value) v6.add(addr);
    }

    const addresses = Array.from(v4);
    const ipv6Addresses = Array.from(v6);
    if (addresses.length === 0 && ipv6Addresses.length === 0) {
      return {
        resolved: false,
        addresses: [],
        ipv6Addresses: [],
        latencyMs: Date.now() - started,
        error: 'Domain did not resolve to any IP address.',
      };
    }

    return {
      resolved: true,
      addresses,
      ipv6Addresses,
      latencyMs: Date.now() - started,
    };
  } catch (err) {
    return {
      resolved: false,
      addresses: [],
      ipv6Addresses: [],
      latencyMs: Date.now() - started,
      error: err instanceof Error ? err.message : 'DNS lookup failed.',
    };
  }
}

function checkResolvedIpsPublic(dnsResult: DnsTelemetry): { ok: boolean; reason?: string } {
  const all = [...dnsResult.addresses, ...dnsResult.ipv6Addresses];
  if (all.length === 0) return { ok: false, reason: 'Unresolved domain' };
  for (const ip of all) {
    if (isPrivateOrReservedIp(ip)) {
      return { ok: false, reason: 'Domain resolves to a private or reserved IP address.' };
    }
  }
  return { ok: true };
}

function inspectTls(hostname: string, port: number): Promise<TlsTelemetry> {
  return new Promise<TlsTelemetry>((resolve) => {
    let settled = false;
    const finish = (result: TlsTelemetry) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: CHECK_TIMEOUT_MS,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() ?? null;
          const authorized = socket.authorized;
          const authErr = socket.authorizationError
            ? String(socket.authorizationError)
            : null;

          if (!cert || Object.keys(cert).length === 0) {
            socket.end();
            finish({
              checked: true,
              hasTls: false,
              valid: false,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysUntilExpiry: null,
              authorizationError: 'No TLS certificate presented',
              protocol,
              error: 'No TLS certificate presented by server.',
            });
            return;
          }

          const toStr = (v: string | string[] | undefined): string | null =>
            Array.isArray(v) ? v.filter(Boolean).join(', ') || null : v ?? null;
          const issuerParts = [
            toStr(cert.issuer?.O),
            toStr(cert.issuer?.CN),
          ].filter((s): s is string => Boolean(s));
          const issuer = issuerParts.length > 0 ? issuerParts.join(' — ') : null;
          const subject = toStr(cert.subject?.CN);
          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          let daysUntilExpiry: number | null = null;
          if (cert.valid_to) {
            const expiryMs = new Date(cert.valid_to).getTime();
            if (!Number.isNaN(expiryMs)) {
              daysUntilExpiry = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          socket.end();
          finish({
            checked: true,
            hasTls: true,
            valid: authorized && (daysUntilExpiry === null || daysUntilExpiry >= 0),
            issuer,
            subject,
            validFrom,
            validTo,
            daysUntilExpiry,
            authorizationError: authErr,
            protocol,
          });
        } catch (err) {
          socket.destroy();
          finish({
            checked: true,
            hasTls: false,
            valid: false,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysUntilExpiry: null,
            authorizationError: null,
            protocol: null,
            error: err instanceof Error ? err.message : 'TLS inspection error.',
          });
        }
      }
    );

    socket.setTimeout(CHECK_TIMEOUT_MS, () => {
      socket.destroy();
      finish({
        checked: true,
        hasTls: false,
        valid: false,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysUntilExpiry: null,
        authorizationError: null,
        protocol: null,
        error: 'TLS handshake timed out.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({
        checked: true,
        hasTls: false,
        valid: false,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysUntilExpiry: null,
        authorizationError: null,
        protocol: null,
        error: err.message || 'TLS connection failed.',
      });
    });
  });
}

async function traceRedirects(startUrl: string): Promise<RedirectTelemetry> {
  const chain: RedirectHop[] = [];
  let currentUrl = startUrl;
  let lastStatusCode: number | null = null;
  let initialRegistrable = '';
  try {
    initialRegistrable = getRegistrableDomain(new URL(startUrl).hostname);
  } catch {
    initialRegistrable = '';
  }

  const MAX_HOPS = 8;
  const deadline = Date.now() + 7000;

  const getHost = (urlStr: string): string => {
    try {
      return new URL(urlStr).hostname.toLowerCase();
    } catch {
      return urlStr;
    }
  };

  try {
    for (let i = 0; i < MAX_HOPS; i++) {
      const remaining = deadline - Date.now();
      if (remaining <= 200) {
        return {
          checked: true,
          finalUrl: currentUrl,
          finalHost: getHost(currentUrl),
          lastStatusCode,
          hops: Math.max(0, chain.length - 1),
          chain,
          crossDomainRedirect:
            getRegistrableDomain(getHost(currentUrl)) !== initialRegistrable,
          error: 'Redirect tracing stopped at time budget.',
        };
      }

      const check = validateAndNormalizeUrl(currentUrl);
      if (!check.valid || !check.normalized || !check.hostname) {
        return {
          checked: true,
          finalUrl: currentUrl,
          finalHost: getHost(currentUrl),
          lastStatusCode,
          hops: Math.max(0, chain.length - 1),
          chain,
          crossDomainRedirect: true,
          error: check.error ?? 'Redirect pointed to a blocked address.',
        };
      }

      // Resolve DNS on each hop to guard against DNS rebinding SSRF
      const hopDns = await inspectDns(check.hostname);
      const ipSafety = checkResolvedIpsPublic(hopDns);
      if (!ipSafety.ok) {
        return {
          checked: true,
          finalUrl: currentUrl,
          finalHost: getHost(currentUrl),
          lastStatusCode,
          hops: Math.max(0, chain.length - 1),
          chain,
          crossDomainRedirect:
            getRegistrableDomain(check.hostname) !== initialRegistrable,
          error: ipSafety.reason ?? 'Blocked redirect destination.',
        };
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(remaining, 2500));

      let resp: Response;
      try {
        resp = await fetch(check.normalized, {
          method: 'HEAD',
          redirect: 'manual',
          signal: controller.signal,
          headers: {
            'User-Agent': 'CyberVanguard-LinkInspector/1.0',
          },
        });
        // Some servers reject HEAD with 405/403; retry once safely with GET and abort body read
        if (resp.status === 405 || resp.status === 403 || resp.status === 501) {
          clearTimeout(timer);
          const getCtrl = new AbortController();
          const getTimer = setTimeout(() => getCtrl.abort(), Math.min(deadline - Date.now(), 2200));
          try {
            resp = await fetch(check.normalized, {
              method: 'GET',
              redirect: 'manual',
              signal: getCtrl.signal,
              headers: {
                'User-Agent': 'CyberVanguard-LinkInspector/1.0',
                Range: 'bytes=0-1024',
              },
            });
            resp.body?.cancel().catch(() => {});
          } finally {
            clearTimeout(getTimer);
          }
        }
      } finally {
        clearTimeout(timer);
      }

      const locationHeader = resp.headers.get('location');
      lastStatusCode = resp.status;
      chain.push({
        url: check.normalized,
        statusCode: resp.status,
        location: locationHeader,
      });

      if (resp.status >= 300 && resp.status < 400 && locationHeader) {
        const nextUrl = new URL(locationHeader, check.normalized).toString();
        currentUrl = nextUrl;
        continue;
      }

      break;
    }

    const finalHost = getHost(currentUrl);
    const crossDomainRedirect =
      initialRegistrable !== '' && getRegistrableDomain(finalHost) !== initialRegistrable;

    return {
      checked: true,
      finalUrl: currentUrl,
      finalHost,
      lastStatusCode,
      hops: Math.max(0, chain.length - 1),
      chain,
      crossDomainRedirect,
    };
  } catch (err) {
    let crossDomainRedirect = false;
    const finalHost = getHost(currentUrl);
    try {
      crossDomainRedirect =
        initialRegistrable !== '' && getRegistrableDomain(finalHost) !== initialRegistrable;
    } catch {
      crossDomainRedirect = false;
    }
    return {
      checked: true,
      finalUrl: currentUrl,
      finalHost,
      lastStatusCode,
      hops: Math.max(0, chain.length - 1),
      chain,
      crossDomainRedirect,
      error: err instanceof Error ? err.message : 'Unable to reach remote server.',
    };
  }
}

const IANA_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const IANA_CACHE_TTL_MS = 24 * 60 * 60 * 1000;

let ianaBootstrapCache: {
  tldMap: Map<string, string[]>;
  expiresAt: number;
} | null = null;

async function getIanaRdapServers(tld: string): Promise<string[]> {
  const key = tld.toLowerCase();
  if (!ianaBootstrapCache || ianaBootstrapCache.expiresAt <= Date.now()) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const resp = await fetch(IANA_BOOTSTRAP_URL, {
        signal: controller.signal,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'CyberVanguard-RDAPBootstrap/1.0',
        },
      });
      if (resp.ok) {
        const data = (await resp.json()) as {
          services?: Array<[string[], string[]]>;
        };
        const map = new Map<string, string[]>();
        for (const entry of data.services ?? []) {
          const [tlds, servers] = entry;
          if (!Array.isArray(tlds) || !Array.isArray(servers)) continue;
          const cleanServers = servers
            .filter((s) => typeof s === 'string' && s.startsWith('https://'))
            .map((s) => (s.endsWith('/') ? s : `${s}/`));
          for (const t of tlds) {
            map.set(t.toLowerCase(), cleanServers);
          }
        }
        if (map.size > 0) {
          ianaBootstrapCache = {
            tldMap: map,
            expiresAt: Date.now() + IANA_CACHE_TTL_MS,
          };
        }
      }
    } catch {
      // Fall through cleanly to direct known registry servers & rdap.org
    } finally {
      clearTimeout(timer);
    }
  }

  return ianaBootstrapCache?.tldMap.get(key) ?? [];
}

async function inspectRdap(hostname: string): Promise<RdapTelemetry> {
  const registrableDomain = getRegistrableDomain(hostname);
  const tld = registrableDomain.split('.').pop()?.toLowerCase() ?? '';

  const candidateSet = new Set<string>();

  // Route .in domains (including .co.in, .gov.in, .ac.in, etc.) directly to NIXI official RDAP
  if (tld === 'in') {
    candidateSet.add(`https://rdap.nixiregistry.in/rdap/domain/${encodeURIComponent(registrableDomain)}`);
  }

  // Consult official IANA RDAP bootstrap (cached 24h)
  const ianaServers = await getIanaRdapServers(tld);
  for (const base of ianaServers.slice(0, 2)) {
    candidateSet.add(`${base}domain/${encodeURIComponent(registrableDomain)}`);
  }

  // Secondary direct registry endpoints & official rdap.org fallback
  if (tld === 'com') {
    candidateSet.add(`https://rdap.verisign.com/com/v1/domain/${encodeURIComponent(registrableDomain)}`);
  } else if (tld === 'net') {
    candidateSet.add(`https://rdap.verisign.com/net/v1/domain/${encodeURIComponent(registrableDomain)}`);
  } else if (tld === 'org') {
    candidateSet.add(`https://rdap.publicinterestregistry.org/rdap/domain/${encodeURIComponent(registrableDomain)}`);
  }
  candidateSet.add(`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`);

  let lastError = 'RDAP record unavailable.';
  const deadline = Date.now() + 6500;

  for (const endpoint of candidateSet) {
    const remaining = deadline - Date.now();
    if (remaining < 400) break;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(remaining, 3200));

    try {
      const resp = await fetch(endpoint, {
        signal: controller.signal,
        headers: {
          Accept: 'application/rdap+json, application/json',
          'User-Agent': 'CyberVanguard-RDAP/1.0',
        },
      });

      if (resp.status === 404) {
        lastError = 'No RDAP registration found (unregistered or inactive).';
        // If an authoritative registry (not the rdap.org aggregator) confirms 404, stop immediately
        if (!endpoint.includes('://rdap.org/')) {
          let sourceHost = 'RDAP';
          try {
            sourceHost = new URL(endpoint).hostname;
          } catch {
            sourceHost = 'RDAP';
          }
          return {
            checked: true,
            registrableDomain,
            registeredAt: null,
            ageDays: null,
            ageLabel: null,
            isNewDomain: false,
            registrar: null,
            source: sourceHost,
            error: lastError,
          };
        }
        continue;
      }
      if (!resp.ok) {
        lastError = `RDAP returned HTTP ${resp.status}`;
        continue;
      }

      const contentType = resp.headers.get('content-type') ?? '';
      if (!contentType.includes('json')) {
        lastError = 'RDAP endpoint returned non-JSON response.';
        continue;
      }

      const data = (await resp.json()) as {
        events?: Array<{ eventAction?: string; eventDate?: string }>;
        entities?: Array<{
          roles?: string[];
          vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
        }>;
      };

      const regEvent = (data.events ?? []).find(
        (ev) => ev.eventAction === 'registration' || ev.eventAction === 'registered'
      );
      const registeredAt = regEvent?.eventDate ? new Date(regEvent.eventDate).toISOString() : null;
      let ageDays: number | null = null;
      let ageLabel: string | null = null;
      if (registeredAt) {
        const regMs = new Date(registeredAt).getTime();
        if (!Number.isNaN(regMs)) {
          ageDays = Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)));
          ageLabel = formatDomainAge(ageDays);
        }
      }

      let registrar: string | null = null;
      const regEntity = (data.entities ?? []).find((e) => (e.roles ?? []).includes('registrar'));
      if (regEntity?.vcardArray?.[1]) {
        const fnEntry = regEntity.vcardArray[1].find((item) => item[0] === 'fn');
        if (fnEntry && typeof fnEntry[3] === 'string') {
          registrar = fnEntry[3];
        }
      }

      let sourceHost = 'RDAP';
      try {
        sourceHost = new URL(endpoint).hostname;
      } catch {
        sourceHost = 'RDAP';
      }

      return {
        checked: true,
        registrableDomain,
        registeredAt,
        ageDays,
        ageLabel,
        isNewDomain: ageDays !== null && ageDays < 30,
        registrar,
        source: sourceHost,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : 'RDAP lookup unavailable.';
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    checked: true,
    registrableDomain,
    registeredAt: null,
    ageDays: null,
    ageLabel: null,
    isNewDomain: false,
    registrar: null,
    source: null,
    error: lastError,
  };
}

export async function runTechnicalInspection(normalizedUrl: string): Promise<TechnicalTelemetry> {
  const parsed = new URL(normalizedUrl);
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : 443;
  const lexical = analyzeUrlLexical(normalizedUrl);

  // Run DNS + RDAP first in parallel; gate TLS + HTTP redirect trace on public IP verification
  const [dnsResult, rdapResult] = await Promise.all([
    inspectDns(hostname),
    inspectRdap(hostname),
  ]);

  const ipSafety = checkResolvedIpsPublic(dnsResult);

  let tlsResult: TlsTelemetry;
  let redirectResult: RedirectTelemetry;

  if (!ipSafety.ok) {
    tlsResult = {
      checked: true,
      hasTls: false,
      valid: false,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysUntilExpiry: null,
      authorizationError: null,
      protocol: null,
      error: dnsResult.resolved ? ipSafety.reason : 'Host could not be resolved.',
    };
    redirectResult = {
      checked: true,
      finalUrl: normalizedUrl,
      finalHost: hostname,
      lastStatusCode: null,
      hops: 0,
      chain: [{ url: normalizedUrl, statusCode: null, location: null }],
      crossDomainRedirect: false,
      error: dnsResult.resolved ? ipSafety.reason : 'Host could not be resolved.',
    };
  } else {
    [tlsResult, redirectResult] = await Promise.all([
      inspectTls(hostname, port > 0 && port < 65536 ? port : 443),
      traceRedirects(normalizedUrl),
    ]);
  }

  return {
    url: normalizedUrl,
    dns: dnsResult,
    tls: tlsResult,
    redirects: redirectResult,
    rdap: rdapResult,
    lexical,
    threatIntelMatch: 'unknown',
    inspectedAt: new Date().toISOString(),
  };
}
