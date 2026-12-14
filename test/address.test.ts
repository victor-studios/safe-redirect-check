import { describe, expect, it } from "vitest";
import { addressList, isPublicAddress } from "../src/index.js";

describe("isPublicAddress", () => {
  it.each([
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "172.15.255.255",
    "172.32.0.1",
    "100.63.255.255",
    "100.128.0.1",
    "192.0.1.1",
    "223.255.255.255",
    "2606:4700:4700::1111",
    "2a00:1450:4001:81b::200e",
    "[2606:4700:4700::1111]",
  ])("accepts %s", (address) => {
    expect(isPublicAddress(address)).toBe(true);
  });

  it.each([
    // IPv4
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "10.255.255.255",
    "100.64.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "127.1.2.3",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.1",
    "255.255.255.255",
    // IPv6
    "::",
    "::1",
    "[::1]",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:8.8.8.8",
    "64:ff9b::7f00:1",
    "fe80::1",
    "fc00::1",
    "fd12:3456:789a::1",
    "ff02::1",
    "2001:db8::1",
    "2001::1",
    "2002:7f00:1::1",
    "3fff::1",
  ])("refuses %s", (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it.each([
    "",
    "localhost",
    "example.com",
    "1.2.3",
    "1.2.3.4.5",
    "999.1.1.1",
    "fe80::1%eth0",
    "0x7f.0.0.1",
    " 1.1.1.1",
  ])("refuses %j, which is not an IP literal", (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it("applies allow and block lists, with block winning", () => {
    const allow = addressList(["127.0.0.1", "10.1.0.0/16", "fd00::/8"]);
    const block = addressList(["8.8.8.8/32", "10.1.2.3"]);
    expect(isPublicAddress("127.0.0.1", { allow })).toBe(true);
    expect(isPublicAddress("127.0.0.2", { allow })).toBe(false);
    expect(isPublicAddress("10.1.200.9", { allow })).toBe(true);
    expect(isPublicAddress("10.2.0.1", { allow })).toBe(false);
    expect(isPublicAddress("fd12::1", { allow })).toBe(true);
    expect(isPublicAddress("8.8.8.8", { block })).toBe(false);
    expect(isPublicAddress("8.8.4.4", { block })).toBe(true);
    expect(isPublicAddress("10.1.2.3", { allow, block })).toBe(false);
  });
});

describe("addressList", () => {
  it("returns undefined for nothing", () => {
    expect(addressList(undefined)).toBeUndefined();
    expect(addressList([])).toBeUndefined();
  });
  it.each(["example.com", "10.0.0.0/33", "::1/129", "10.0.0.0/8/8", "10.0.0.0/x", "10.0.0/8", ""])(
    "rejects %j",
    (entry) => {
      expect(() => addressList([entry])).toThrow(TypeError);
    },
  );
});
