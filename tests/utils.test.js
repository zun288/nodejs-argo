const os = require('os');
const fs = require('fs');
const path = require('path');

const {
  generateRandomName,
  getSystemArchitecture,
  getFilesForArchitecture,
  buildConfig,
  cleanupOldFiles,
  argoType,
  buildSubContent,
  extractDomainsFromLog,
  isNezhaTls,
  getNezhaTlsFlag,
  buildNezhaV1Config,
  isValidUUID,
  getArgoAuthType,
} = require('../src/utils');

// ─── generateRandomName ───────────────────────────────────────────────────────

describe('generateRandomName', () => {
  test('returns a string of length 6', () => {
    const name = generateRandomName();
    expect(name).toHaveLength(6);
  });

  test('contains only lowercase letters', () => {
    for (let i = 0; i < 50; i++) {
      const name = generateRandomName();
      expect(name).toMatch(/^[a-z]{6}$/);
    }
  });

  test('generates different names on successive calls (non-deterministic)', () => {
    const names = new Set();
    for (let i = 0; i < 100; i++) {
      names.add(generateRandomName());
    }
    // With 26^6 possibilities, 100 calls should yield many unique values
    expect(names.size).toBeGreaterThan(90);
  });
});

// ─── getSystemArchitecture ────────────────────────────────────────────────────

describe('getSystemArchitecture', () => {
  const originalArch = os.arch;

  afterEach(() => {
    os.arch = originalArch;
  });

  test('returns "arm" for arm architecture', () => {
    os.arch = () => 'arm';
    expect(getSystemArchitecture()).toBe('arm');
  });

  test('returns "arm" for arm64 architecture', () => {
    os.arch = () => 'arm64';
    expect(getSystemArchitecture()).toBe('arm');
  });

  test('returns "arm" for aarch64 architecture', () => {
    os.arch = () => 'aarch64';
    expect(getSystemArchitecture()).toBe('arm');
  });

  test('returns "amd" for x64 architecture', () => {
    os.arch = () => 'x64';
    expect(getSystemArchitecture()).toBe('amd');
  });

  test('returns "amd" for ia32 architecture', () => {
    os.arch = () => 'ia32';
    expect(getSystemArchitecture()).toBe('amd');
  });

  test('returns "amd" for unknown architecture', () => {
    os.arch = () => 'mips';
    expect(getSystemArchitecture()).toBe('amd');
  });
});

// ─── getFilesForArchitecture ──────────────────────────────────────────────────

describe('getFilesForArchitecture', () => {
  const baseOptions = {
    webPath: '/tmp/web',
    botPath: '/tmp/bot',
    npmPath: '/tmp/npm',
    phpPath: '/tmp/php',
    NEZHA_SERVER: '',
    NEZHA_KEY: '',
    NEZHA_PORT: '',
  };

  test('returns amd URLs for amd architecture without nezha', () => {
    const files = getFilesForArchitecture('amd', baseOptions);
    expect(files).toHaveLength(2);
    expect(files[0].fileUrl).toContain('amd64');
    expect(files[0].fileName).toBe('/tmp/web');
    expect(files[1].fileUrl).toContain('amd64');
    expect(files[1].fileName).toBe('/tmp/bot');
  });

  test('returns arm URLs for arm architecture without nezha', () => {
    const files = getFilesForArchitecture('arm', baseOptions);
    expect(files).toHaveLength(2);
    expect(files[0].fileUrl).toContain('arm64');
    expect(files[1].fileUrl).toContain('arm64');
  });

  test('includes npm agent when NEZHA_SERVER, NEZHA_KEY, and NEZHA_PORT are set', () => {
    const opts = {
      ...baseOptions,
      NEZHA_SERVER: 'nz.example.com',
      NEZHA_KEY: 'secret123',
      NEZHA_PORT: '443',
    };
    const files = getFilesForArchitecture('amd', opts);
    expect(files).toHaveLength(3);
    expect(files[0].fileName).toBe('/tmp/npm');
    expect(files[0].fileUrl).toContain('agent');
  });

  test('includes php v1 when NEZHA_SERVER and NEZHA_KEY set but no NEZHA_PORT', () => {
    const opts = {
      ...baseOptions,
      NEZHA_SERVER: 'nz.example.com',
      NEZHA_KEY: 'secret123',
      NEZHA_PORT: '',
    };
    const files = getFilesForArchitecture('amd', opts);
    expect(files).toHaveLength(3);
    expect(files[0].fileName).toBe('/tmp/php');
    expect(files[0].fileUrl).toContain('v1');
  });

  test('arm architecture includes arm agent URL with NEZHA_PORT', () => {
    const opts = {
      ...baseOptions,
      NEZHA_SERVER: 'nz.example.com',
      NEZHA_KEY: 'key',
      NEZHA_PORT: '8008',
    };
    const files = getFilesForArchitecture('arm', opts);
    expect(files[0].fileUrl).toContain('arm64');
    expect(files[0].fileUrl).toContain('agent');
  });

  test('does not include agent if NEZHA_KEY is empty', () => {
    const opts = {
      ...baseOptions,
      NEZHA_SERVER: 'nz.example.com',
      NEZHA_KEY: '',
      NEZHA_PORT: '443',
    };
    const files = getFilesForArchitecture('amd', opts);
    expect(files).toHaveLength(2);
  });
});

// ─── buildConfig ──────────────────────────────────────────────────────────────

describe('buildConfig', () => {
  const uuid = '9afd1229-b893-40c1-84dd-51e7ce204913';
  const argoPort = 8001;

  test('returns valid config object with correct structure', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config).toHaveProperty('log');
    expect(config).toHaveProperty('inbounds');
    expect(config).toHaveProperty('dns');
    expect(config).toHaveProperty('outbounds');
  });

  test('inbounds contains 5 entries', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.inbounds).toHaveLength(5);
  });

  test('first inbound uses provided argo port', () => {
    const config = buildConfig(9000, uuid);
    expect(config.inbounds[0].port).toBe(9000);
  });

  test('vless inbound uses provided uuid', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.inbounds[0].settings.clients[0].id).toBe(uuid);
  });

  test('vmess inbound uses provided uuid', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.inbounds[3].settings.clients[0].id).toBe(uuid);
  });

  test('trojan inbound uses uuid as password', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.inbounds[4].settings.clients[0].password).toBe(uuid);
  });

  test('outbounds contain freedom and blackhole', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.outbounds[0].protocol).toBe('freedom');
    expect(config.outbounds[1].protocol).toBe('blackhole');
  });

  test('dns uses DoH', () => {
    const config = buildConfig(argoPort, uuid);
    expect(config.dns.servers[0]).toContain('https+local://');
  });

  test('fallbacks have correct destination ports', () => {
    const config = buildConfig(argoPort, uuid);
    const fallbacks = config.inbounds[0].settings.fallbacks;
    expect(fallbacks[0].dest).toBe(3001);
    expect(fallbacks[1].dest).toBe(3002);
    expect(fallbacks[2].dest).toBe(3003);
    expect(fallbacks[3].dest).toBe(3004);
  });
});

// ─── cleanupOldFiles ──────────────────────────────────────────────────────────

describe('cleanupOldFiles', () => {
  const testDir = path.join(os.tmpdir(), 'test-cleanup-' + Date.now());

  beforeEach(() => {
    fs.mkdirSync(testDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(testDir, { recursive: true, force: true });
  });

  test('removes all files in a directory', () => {
    fs.writeFileSync(path.join(testDir, 'a.txt'), 'hello');
    fs.writeFileSync(path.join(testDir, 'b.txt'), 'world');
    cleanupOldFiles(testDir);
    const remaining = fs.readdirSync(testDir);
    expect(remaining).toHaveLength(0);
  });

  test('does not crash on empty directory', () => {
    expect(() => cleanupOldFiles(testDir)).not.toThrow();
  });

  test('does not crash on non-existent directory', () => {
    expect(() => cleanupOldFiles('/non/existent/path')).not.toThrow();
  });

  test('does not remove subdirectories', () => {
    fs.mkdirSync(path.join(testDir, 'subdir'));
    fs.writeFileSync(path.join(testDir, 'file.txt'), 'data');
    cleanupOldFiles(testDir);
    const remaining = fs.readdirSync(testDir);
    expect(remaining).toContain('subdir');
    expect(remaining).not.toContain('file.txt');
  });
});

// ─── argoType ─────────────────────────────────────────────────────────────────

describe('argoType', () => {
  test('returns type "none" when argoAuth is empty', () => {
    const result = argoType('', 'example.com', 8001, '/tmp');
    expect(result.type).toBe('none');
  });

  test('returns type "none" when argoDomain is empty', () => {
    const result = argoType('sometoken', '', 8001, '/tmp');
    expect(result.type).toBe('none');
  });

  test('returns type "token" for a regular token', () => {
    const token = 'eyJhIjoiYjc0ZThmNmE2MmIwNGM5ZmJlNzc2';
    const result = argoType(token, 'tunnel.example.com', 8001, '/tmp');
    expect(result.type).toBe('token');
  });

  test('returns type "json" with tunnelYaml for TunnelSecret auth', () => {
    // Simulate a JSON auth string that contains "TunnelSecret"
    const jsonAuth = '{"AccountTag":"a","TunnelSecret":"s","TunnelID":"tid","TunnelName":"t","Extra1":"e1","Extra2":"e2"}';
    const result = argoType(jsonAuth, 'tunnel.example.com', 8001, '/tmp');
    expect(result.type).toBe('json');
    expect(result.tunnelYaml).toBeDefined();
    expect(result.tunnelYaml).toContain('tunnel.example.com');
    expect(result.tunnelYaml).toContain('8001');
    expect(result.tunnelYaml).toContain('credentials-file');
  });
});

// ─── buildSubContent ──────────────────────────────────────────────────────────

describe('buildSubContent', () => {
  const params = {
    uuid: '9afd1229-b893-40c1-84dd-51e7ce204913',
    cfip: 'www.visa.com.tw',
    cfport: 443,
    argoDomain: 'test.trycloudflare.com',
    nodeName: 'TestNode',
  };

  test('returns a base64-encoded string', () => {
    const result = buildSubContent(params);
    expect(() => Buffer.from(result, 'base64').toString('utf-8')).not.toThrow();
  });

  test('decoded content contains vless link', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain('vless://');
  });

  test('decoded content contains vmess link', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain('vmess://');
  });

  test('decoded content contains trojan link', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain('trojan://');
  });

  test('decoded content contains the uuid', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain(params.uuid);
  });

  test('decoded content contains the node name', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain('TestNode');
  });

  test('decoded content contains the argo domain', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    expect(decoded).toContain('test.trycloudflare.com');
  });

  test('vmess link is valid base64 JSON', () => {
    const result = buildSubContent(params);
    const decoded = Buffer.from(result, 'base64').toString('utf-8');
    const vmessLine = decoded.split('\n').find(l => l.startsWith('vmess://'));
    const vmessPayload = vmessLine.replace('vmess://', '');
    const vmessObj = JSON.parse(Buffer.from(vmessPayload, 'base64').toString('utf-8'));
    expect(vmessObj.ps).toBe('TestNode');
    expect(vmessObj.add).toBe('www.visa.com.tw');
    expect(vmessObj.id).toBe(params.uuid);
  });
});

// ─── extractDomainsFromLog ────────────────────────────────────────────────────

describe('extractDomainsFromLog', () => {
  test('extracts trycloudflare.com domains from log content', () => {
    const log = `
2024-01-01 INFO Starting tunnel
2024-01-01 INFO https://abc-def-123.trycloudflare.com registered
2024-01-01 INFO Connection established
    `;
    const domains = extractDomainsFromLog(log);
    expect(domains).toEqual(['abc-def-123.trycloudflare.com']);
  });

  test('extracts multiple domains', () => {
    const log = `
https://first.trycloudflare.com/
http://second.trycloudflare.com
    `;
    const domains = extractDomainsFromLog(log);
    expect(domains).toHaveLength(2);
    expect(domains).toContain('first.trycloudflare.com');
    expect(domains).toContain('second.trycloudflare.com');
  });

  test('returns empty array when no domains found', () => {
    const log = 'No tunnels here\nJust regular logs';
    const domains = extractDomainsFromLog(log);
    expect(domains).toEqual([]);
  });

  test('does not match non-trycloudflare domains', () => {
    const log = 'https://example.com\nhttps://google.com';
    const domains = extractDomainsFromLog(log);
    expect(domains).toEqual([]);
  });

  test('handles empty string input', () => {
    expect(extractDomainsFromLog('')).toEqual([]);
  });
});

// ─── isNezhaTls ───────────────────────────────────────────────────────────────

describe('isNezhaTls', () => {
  test('returns true for port 443', () => {
    expect(isNezhaTls('nz.example.com:443')).toBe(true);
  });

  test('returns true for port 8443', () => {
    expect(isNezhaTls('nz.example.com:8443')).toBe(true);
  });

  test('returns true for port 2096', () => {
    expect(isNezhaTls('nz.example.com:2096')).toBe(true);
  });

  test('returns true for port 2087', () => {
    expect(isNezhaTls('nz.example.com:2087')).toBe(true);
  });

  test('returns true for port 2083', () => {
    expect(isNezhaTls('nz.example.com:2083')).toBe(true);
  });

  test('returns true for port 2053', () => {
    expect(isNezhaTls('nz.example.com:2053')).toBe(true);
  });

  test('returns false for non-TLS port 8008', () => {
    expect(isNezhaTls('nz.example.com:8008')).toBe(false);
  });

  test('returns false for port 80', () => {
    expect(isNezhaTls('nz.example.com:80')).toBe(false);
  });

  test('returns false when no port specified', () => {
    expect(isNezhaTls('nz.example.com')).toBe(false);
  });
});

// ─── getNezhaTlsFlag ──────────────────────────────────────────────────────────

describe('getNezhaTlsFlag', () => {
  test('returns "--tls" for port 443', () => {
    expect(getNezhaTlsFlag('443')).toBe('--tls');
  });

  test('returns "--tls" for port 8443', () => {
    expect(getNezhaTlsFlag('8443')).toBe('--tls');
  });

  test('returns empty string for non-TLS port', () => {
    expect(getNezhaTlsFlag('8008')).toBe('');
  });

  test('returns empty string for arbitrary port', () => {
    expect(getNezhaTlsFlag('9000')).toBe('');
  });
});

// ─── buildNezhaV1Config ───────────────────────────────────────────────────────

describe('buildNezhaV1Config', () => {
  const params = {
    nezhaKey: 'test-secret-key',
    nezhaServer: 'nz.example.com:8443',
    uuid: '9afd1229-b893-40c1-84dd-51e7ce204913',
    tls: 'true',
  };

  test('contains client_secret', () => {
    const config = buildNezhaV1Config(params);
    expect(config).toContain('client_secret: test-secret-key');
  });

  test('contains server address', () => {
    const config = buildNezhaV1Config(params);
    expect(config).toContain('server: nz.example.com:8443');
  });

  test('contains uuid', () => {
    const config = buildNezhaV1Config(params);
    expect(config).toContain('uuid: 9afd1229-b893-40c1-84dd-51e7ce204913');
  });

  test('contains tls setting', () => {
    const config = buildNezhaV1Config(params);
    expect(config).toContain('tls: true');
  });

  test('has disable_auto_update set to true', () => {
    const config = buildNezhaV1Config(params);
    expect(config).toContain('disable_auto_update: true');
  });

  test('sets tls to false when port is not TLS', () => {
    const config = buildNezhaV1Config({ ...params, tls: 'false' });
    expect(config).toContain('tls: false');
  });
});

// ─── isValidUUID ──────────────────────────────────────────────────────────────

describe('isValidUUID', () => {
  test('returns true for valid UUID', () => {
    expect(isValidUUID('9afd1229-b893-40c1-84dd-51e7ce204913')).toBe(true);
  });

  test('returns true for uppercase UUID', () => {
    expect(isValidUUID('9AFD1229-B893-40C1-84DD-51E7CE204913')).toBe(true);
  });

  test('returns false for invalid UUID (missing segment)', () => {
    expect(isValidUUID('9afd1229-b893-40c1-84dd')).toBe(false);
  });

  test('returns false for empty string', () => {
    expect(isValidUUID('')).toBe(false);
  });

  test('returns false for random string', () => {
    expect(isValidUUID('not-a-uuid-at-all')).toBe(false);
  });

  test('returns false for UUID without dashes', () => {
    expect(isValidUUID('9afd1229b89340c184dd51e7ce204913')).toBe(false);
  });
});

// ─── getArgoAuthType ──────────────────────────────────────────────────────────

describe('getArgoAuthType', () => {
  test('returns "token" for a long alphanumeric token', () => {
    const token = 'eyJhIjoiYjc0ZThmNmE2MmIwNGM5ZmJlNzc2YjNkNjVlYjRhZGQiLCJ0IjoiYTJjZjlhYWItMGY0Ni00YjRlLTg3MTktOTkxYjZjYWI0NmVkIiwicyI6Ik1XWTFaR1F5TnpRdE1qbGlNeTAwTURJekxUaGpNV0V0';
    expect(getArgoAuthType(token)).toBe('token');
  });

  test('returns "json" for TunnelSecret JSON', () => {
    const json = '{"AccountTag":"abc","TunnelSecret":"xyz","TunnelID":"123"}';
    expect(getArgoAuthType(json)).toBe('json');
  });

  test('returns "temporary" for other strings', () => {
    expect(getArgoAuthType('short')).toBe('temporary');
  });

  test('returns "temporary" for empty string', () => {
    expect(getArgoAuthType('')).toBe('temporary');
  });
});
