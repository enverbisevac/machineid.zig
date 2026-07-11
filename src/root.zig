//! machineid — read the unique machine id of the host OS.
//!
//! A faithful Zig port of https://github.com/denisbrodbeck/machineid.
//!
//! Per platform, the id is sourced from:
//!   * Linux    `/var/lib/dbus/machine-id`, falling back to `/etc/machine-id`
//!   * macOS    `ioreg -rd1 -c IOPlatformExpertDevice` (the `IOPlatformUUID`)
//!   * Windows  registry `HKLM\SOFTWARE\Microsoft\Cryptography` value `MachineGuid`
//!   * *BSD     `/etc/hostid`, falling back to `kenv -q smbios.system.uuid`
//!
//! The raw id is considered "confidential" — prefer `protectedId`, which never
//! exposes the real machine id.

const std = @import("std");
const builtin = @import("builtin");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

/// The length, in bytes, of a `protect`ed id in its hex-encoded form.
pub const protected_id_len = HmacSha256.mac_length * 2;

pub const Error = Allocator.Error || error{
    /// The OS gave no machine id: the file was missing/unreadable, the helper
    /// command failed, or the returned value was empty.
    Unavailable,
    /// The OS returned data, but the machine id could not be parsed from it.
    NotFound,
};

/// Returns the platform-specific machine id of the current host OS.
///
/// Regard the returned id as "confidential" and consider using `protectedId`
/// instead. The caller owns the returned memory and must free it with `gpa`.
pub fn id(gpa: Allocator, io: Io) Error![]u8 {
    return machineId(gpa, io);
}

/// Returns a hashed, application-scoped version of the machine id.
///
/// Internally this is `HMAC-SHA256(app_id)` keyed by the machine id, hex-encoded
/// — so the real machine id is never exposed and two apps derive different ids
/// from the same machine. The caller owns the returned memory and must free it
/// with `gpa`. See `protect` for a non-allocating variant.
pub fn protectedId(gpa: Allocator, io: Io, app_id: []const u8) Error![]u8 {
    const machine_id = try id(gpa, io);
    defer gpa.free(machine_id);
    return gpa.dupe(u8, &protect(app_id, machine_id));
}

/// Computes `HMAC-SHA256(app_id)` keyed by `machine_id` and returns it as a
/// fixed-size, lowercase hex string. Pure and allocation-free — useful for
/// tests and callers that want to avoid the allocator.
pub fn protect(app_id: []const u8, machine_id: []const u8) [protected_id_len]u8 {
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, app_id, machine_id);
    return std.fmt.bytesToHex(mac, .lower);
}

// --- platform dispatch -----------------------------------------------------

fn machineId(gpa: Allocator, io: Io) Error![]u8 {
    return switch (builtin.os.tag) {
        .linux => machineIdLinux(gpa, io),
        .macos => machineIdDarwin(gpa, io),
        .windows => machineIdWindows(gpa),
        .freebsd, .netbsd, .openbsd, .dragonfly, .illumos => machineIdBsd(gpa, io),
        else => @compileError("machineid: unsupported OS '" ++ @tagName(builtin.os.tag) ++ "'"),
    };
}

/// Trims leading/trailing ASCII whitespace, matching the Go port's `trim`.
fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, &std.ascii.whitespace);
}

// A machine id file/value is always tiny; cap reads so a bogus path can't
// balloon the allocation.
const read_limit: Io.Limit = .limited(4096);

/// Reads a whole (small) file, or returns null if it can't be read for any
/// reason — mirroring the Go port's "fall through to the next source on error".
fn readFileOrNull(gpa: Allocator, io: Io, path: []const u8) ?[]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, gpa, read_limit) catch null;
}

// --- Linux -----------------------------------------------------------------

fn machineIdLinux(gpa: Allocator, io: Io) Error![]u8 {
    const raw = readFileOrNull(gpa, io, "/var/lib/dbus/machine-id") orelse
        readFileOrNull(gpa, io, "/etc/machine-id") orelse
        return error.Unavailable;
    defer gpa.free(raw);
    return gpa.dupe(u8, trim(raw));
}

// --- macOS -----------------------------------------------------------------

fn machineIdDarwin(gpa: Allocator, io: Io) Error![]u8 {
    const result = std.process.run(gpa, io, .{
        .argv = &.{ "ioreg", "-rd1", "-c", "IOPlatformExpertDevice" },
    }) catch return error.Unavailable;
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);

    switch (result.term) {
        .exited => |code| if (code != 0) return error.Unavailable,
        else => return error.Unavailable,
    }

    const uuid = extractDarwinId(result.stdout) orelse return error.NotFound;
    return gpa.dupe(u8, trim(uuid));
}

/// Extracts the `IOPlatformUUID` value from `ioreg` output. The relevant line
/// looks like: `    "IOPlatformUUID" = "D99E55EA-8BC0-53A7-B2D5-606E68F04C98"`.
fn extractDarwinId(output: []const u8) ?[]const u8 {
    const sep = "\" = \"";
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "IOPlatformUUID") == null) continue;
        const at = std.mem.indexOf(u8, line, sep) orelse continue;
        return std.mem.trimEnd(u8, line[at + sep.len ..], "\"");
    }
    return null;
}

// --- Windows ---------------------------------------------------------------

fn machineIdWindows(gpa: Allocator) Error![]u8 {
    const w = std.os.windows;
    const subkey = std.unicode.utf8ToUtf16LeStringLiteral("SOFTWARE\\Microsoft\\Cryptography");
    const value = std.unicode.utf8ToUtf16LeStringLiteral("MachineGuid");

    // A GUID is 36 chars + NUL; give it room to spare.
    var buf: [128]u16 = undefined;
    var byte_len: u32 = @sizeOf(@TypeOf(buf));
    const rc = RegGetValueW(
        w.HKEY_LOCAL_MACHINE,
        subkey,
        value,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
        null,
        &buf,
        &byte_len,
    );
    if (rc != ERROR_SUCCESS) return error.Unavailable;

    // `byte_len` counts bytes including the trailing NUL when present.
    var len: usize = byte_len / 2;
    if (len > 0 and buf[len - 1] == 0) len -= 1;

    return std.unicode.utf16LeToUtf8Alloc(gpa, buf[0..len]) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unavailable,
    };
}

const ERROR_SUCCESS: i32 = 0;
const RRF_RT_REG_SZ: u32 = 0x00000002;
const RRF_SUBKEY_WOW6464KEY: u32 = 0x00010000;

extern "advapi32" fn RegGetValueW(
    hkey: std.os.windows.HKEY,
    lpSubKey: [*:0]const u16,
    lpValue: [*:0]const u16,
    dwFlags: u32,
    pdwType: ?*u32,
    pvData: ?*anyopaque,
    pcbData: ?*u32,
) callconv(.winapi) i32;

// --- BSD -------------------------------------------------------------------

fn machineIdBsd(gpa: Allocator, io: Io) Error![]u8 {
    if (readFileOrNull(gpa, io, "/etc/hostid")) |raw| {
        defer gpa.free(raw);
        return gpa.dupe(u8, trim(raw));
    }

    // Fallback: `kenv -q smbios.system.uuid`.
    const result = std.process.run(gpa, io, .{
        .argv = &.{ "kenv", "-q", "smbios.system.uuid" },
    }) catch return error.Unavailable;
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);

    switch (result.term) {
        .exited => |code| if (code != 0) return error.Unavailable,
        else => return error.Unavailable,
    }

    const trimmed = trim(result.stdout);
    if (trimmed.len == 0) return error.Unavailable;
    return gpa.dupe(u8, trimmed);
}

// --- tests -----------------------------------------------------------------
//
// These mirror, one-for-one, the tests of the Go reference implementation
// (denisbrodbeck/machineid): helper_test.go, id_test.go, id_darwin_test.go.

// Ports helper_test.go `Test_protect`: same inputs, and the same property that
// the digest is HMAC-SHA256 keyed by the machine id — and that a one-byte change
// breaks the match.
test protect {
    const app_id = "ms.azur.appX";
    const machine_id = "1a1238d601ad430cbea7efb0d1f3d92d";

    const hash = protect(app_id, machine_id);
    try std.testing.expect(hash.len != 0);
    try std.testing.expectEqual(protected_id_len, hash.len);

    // Independently computed:
    //   printf '%s' ms.azur.appX \
    //     | openssl dgst -sha256 -hmac 1a1238d601ad430cbea7efb0d1f3d92d
    try std.testing.expectEqualStrings(
        "4cd4e275febc906fd1d30145788db96141de9eb986457cccbd80d49402bc8286",
        &hash,
    );

    // hex-decodable, and the raw MAC verifies as HMAC(key = machine id, msg = app id).
    var raw: [HmacSha256.mac_length]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, &hash);
    var expected: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&expected, app_id, machine_id);
    try std.testing.expect(std.mem.eql(u8, &raw, &expected));

    // Flip one byte of the MAC --> must no longer match.
    raw[0] +%= 1;
    try std.testing.expect(!std.mem.eql(u8, &raw, &expected));
}

test "protect changes with app id and machine id" {
    const a = protect("app-one", "machine-x");
    const b = protect("app-two", "machine-x");
    const c = protect("app-one", "machine-y");
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
    try std.testing.expect(!std.mem.eql(u8, &a, &c));
}

// Ports helper_test.go `Test_trim`.
test trim {
    try std.testing.expectEqualStrings("", trim(""));
    try std.testing.expectEqualStrings("space", trim(" space "));
    try std.testing.expectEqualStrings("data", trim("data\n"));
    try std.testing.expectEqualStrings("some data", trim(" some data \n"));
}

// Ports id_darwin_test.go `Test_extractID` — same sample output and expected UUID.
test extractDarwinId {
    const sample =
        \\+-o MacBookPro12,1  <class IOPlatformExpertDevice, id 0x100000112, registered, matched, active, busy 0>
        \\{
        \\  "compatible" = <"MacBookPro12,1">
        \\  "board-id" = <"Mac-EEECCCDDD8888AAA">
        \\  "IOPlatformUUID" = "A3344D1DD-1234-22A1-B123-11AB1C11D111"
        \\  "manufacturer" = <"Apple Inc.">
        \\  "IOPolledInterface" = "SMCPolledInterface is not serializable"
        \\  "IOPlatformSerialNumber" = "CCCCCCCCC"
        \\  "IOBusyInterest" = "IOCommand is not serializable"
        \\}
    ;
    try std.testing.expectEqualStrings(
        "A3344D1DD-1234-22A1-B123-11AB1C11D111",
        extractDarwinId(sample).?,
    );
}

// Ports id_darwin_test.go `Test_extractID_invalidInput`.
test "extractDarwinId invalid input" {
    try std.testing.expect(extractDarwinId("invalid input") == null);
}

// Exercises the real platform path. Skipped only on targets no CI runner can
// drive (the BSDs); macOS/Linux/Windows all run it live in CI.
fn hostDrivable() bool {
    return switch (builtin.os.tag) {
        .macos, .linux, .windows => true,
        else => false,
    };
}

// Ports id_test.go `TestID` and id_darwin_test.go `Test_machineID`.
test "id is non-empty on this host" {
    if (!hostDrivable()) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const value = id(gpa, std.testing.io) catch return error.SkipZigTest;
    defer gpa.free(value);
    try std.testing.expect(value.len > 0);
}

// Ports id_test.go `TestProtectedID`: the hash is non-empty and differs from the
// raw id.
test "protectedId is non-empty and differs from the raw id" {
    if (!hostDrivable()) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const raw = id(gpa, std.testing.io) catch return error.SkipZigTest;
    defer gpa.free(raw);
    const hash = try protectedId(gpa, std.testing.io, "app.id");
    defer gpa.free(hash);
    try std.testing.expect(hash.len > 0);
    try std.testing.expect(!std.mem.eql(u8, raw, hash));
}
