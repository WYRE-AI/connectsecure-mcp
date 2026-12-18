import { describe, expect, it, vi, afterEach } from 'vitest';
import { isAllowedPodHost, normalizePodUrl, pinPodUrl, rejectIfRedirect } from '../pod-url.js';
import { PodUrlError } from '../types.js';
import { isPublicIp } from '../safe-url.js';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  delete process.env.CONNECTSECURE_ALLOWED_POD_HOSTS;
});

describe('normalizePodUrl', () => {
  it('strips path and trailing slash to origin', () => {
    expect(normalizePodUrl('https://pod401.myconnectsecure.com/apidocs/')).toBe('https://pod401.myconnectsecure.com');
    expect(normalizePodUrl('https://pod401.myconnectsecure.com/')).toBe('https://pod401.myconnectsecure.com');
  });

  it('rejects the portal host', () => {
    expect(() => normalizePodUrl('https://portal.myconnectsecure.com')).toThrow(/not portal/);
    expect(() => normalizePodUrl('https://portal.myconnectsecure.com.')).toThrow(/not portal/);
  });

  it('rejects non-https', () => {
    expect(() => normalizePodUrl('http://pod401.myconnectsecure.com')).toThrow(/https/);
  });

  it('rejects non-443 ports before credentials can be sent', () => {
    expect(() => normalizePodUrl('https://pod401.myconnectsecure.com:8443')).toThrow(/port 443/);
  });

  it('rejects hosts outside the built-in cloud suffix', () => {
    expect(() => normalizePodUrl('https://evil.example.com')).toThrow(/not an approved ConnectSecure pod/);
    expect(() => normalizePodUrl('https://myconnectsecure.com.evil.example')).toThrow(/not an approved/);
  });

  it('allows exact on-prem hosts from CONNECTSECURE_ALLOWED_POD_HOSTS', () => {
    process.env.CONNECTSECURE_ALLOWED_POD_HOSTS = 'connectsecure.customer.example,cs-api.internal.example';
    expect(normalizePodUrl('https://connectsecure.customer.example/path')).toBe('https://connectsecure.customer.example');
    expect(isAllowedPodHost('cs-api.internal.example')).toBe(true);
    expect(isAllowedPodHost('other.internal.example')).toBe(false);
  });

  it('keeps IPv6 brackets when the host is explicitly allowlisted', () => {
    process.env.CONNECTSECURE_ALLOWED_POD_HOSTS = '2001:db8::1';
    expect(normalizePodUrl('https://[2001:db8::1]/path')).toBe('https://[2001:db8::1]');
  });

  it('matches an expanded allowlisted IPv6 literal to the compressed URL host', () => {
    process.env.CONNECTSECURE_ALLOWED_POD_HOSTS = '2606:4700:4700:0:0:0:0:1111';
    expect(normalizePodUrl('https://[2606:4700:4700::1111]/path')).toBe('https://[2606:4700:4700::1111]');
    expect(isAllowedPodHost('2606:4700:4700:0:0:0:0:1111')).toBe(true);
  });

  it('rejects empty / invalid', () => {
    expect(() => normalizePodUrl('')).toThrow(PodUrlError);
    expect(() => normalizePodUrl('not-a-url')).toThrow(PodUrlError);
  });
});

describe('SSRF rejection', () => {
  it('rejects loopback, link-local, and metadata literals', async () => {
    process.env.CONNECTSECURE_ALLOWED_POD_HOSTS = '127.0.0.1,169.254.169.254,10.0.0.1,192.168.1.1,::1';
    await expect(pinPodUrl('https://127.0.0.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://169.254.169.254')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://10.0.0.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://192.168.1.1')).rejects.toThrow(/non-public|rejected/i);
    await expect(pinPodUrl('https://[::1]')).rejects.toThrow(/non-public/i);
  });

  it('isPublicIp matches Conduit rules for common cases', () => {
    expect(isPublicIp('8.8.8.8')).toBe(true);
    expect(isPublicIp('1.1.1.1')).toBe(true);
    expect(isPublicIp('127.0.0.1')).toBe(false);
    expect(isPublicIp('169.254.169.254')).toBe(false);
    expect(isPublicIp('10.1.2.3')).toBe(false);
    expect(isPublicIp('172.16.0.1')).toBe(false);
    expect(isPublicIp('192.168.0.1')).toBe(false);
    expect(isPublicIp('100.64.1.1')).toBe(false);
  });

  it('rejectIfRedirect throws on 3xx', () => {
    const res = new Response(null, { status: 302, headers: { Location: 'https://169.254.169.254/' } });
    expect(() => rejectIfRedirect(res)).toThrow(/redirect/);
  });
});
