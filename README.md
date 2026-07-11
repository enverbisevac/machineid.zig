# machineid

Get the unique, per-host machine id in Zig — a faithful port of Go's
[`denisbrodbeck/machineid`](https://github.com/denisbrodbeck/machineid).

The id is native to each OS, stable across reboots, and does **not** require
admin privileges to read:

| OS          | Source                                                                     |
| ----------- | -------------------------------------------------------------------------- |
| **Linux**   | `/var/lib/dbus/machine-id`, falling back to `/etc/machine-id`              |
| **macOS**   | `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice`               |
| **Windows** | registry `HKLM\SOFTWARE\Microsoft\Cryptography` value `MachineGuid`         |
| **\*BSD**   | `/etc/hostid`, falling back to `kenv -q smbios.system.uuid`                |

## Zig version

Builds on the official Zig **0.16.0** release **and** on current Zig **dev**
(nightly) toolchains from a single branch. The library uses the `std.Io`
interface, which both toolchains provide, so `src/` is version-agnostic. Only
one spot in `build.zig` differs between toolchains (argument passthrough), and it
adapts at comptime via `@hasDecl` feature detection — no version pinning, no
separate branch.

## Library usage

```zig
const machineid = @import("machineid");

// The raw id is "confidential" — prefer `protectedId` in real code.
const raw = try machineid.id(gpa, io);
defer gpa.free(raw);

// A hashed, app-scoped id: HMAC-SHA256(app_id) keyed by the machine id.
// The real machine id is never exposed, and each app derives a distinct id.
const scoped = try machineid.protectedId(gpa, io, "com.example.myapp");
defer gpa.free(scoped);

// Non-allocating variant when you already hold the machine id:
const hex: [machineid.protected_id_len]u8 = machineid.protect("com.example.myapp", raw);
```

`io` is a `std.Io` instance (e.g. `init.io` in `main`, or `std.testing.io` in
tests). Both `id` and `protectedId` return heap-allocated memory the caller owns.

## CLI

```
$ zig build run                      # print the raw machine id
$ zig build run -- --app myAppName   # print the app-scoped (hashed) id
```

## Add as a dependency

```sh
zig fetch --save <url-to-this-package>
```

```zig
// build.zig
const machineid = b.dependency("machineid", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("machineid", machineid.module("machineid"));
```

On Windows the module links `advapi32` for you.

## Security note

Treat the raw `id` as confidential: it uniquely identifies the host. Expose only
`protectedId`, which is a one-way HMAC and cannot be reversed to the machine id.

## License

[MIT](LICENSE). A Zig port of the MIT-licensed
[`denisbrodbeck/machineid`](https://github.com/denisbrodbeck/machineid).
