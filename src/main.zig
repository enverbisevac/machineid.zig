const std = @import("std");
const Io = std.Io;

const machineid = @import("machineid");

const usage =
    \\Usage: machineid [--app <app-id>]
    \\
    \\Prints the unique machine id of the host OS.
    \\
    \\  --app <app-id>   Print a hashed, app-scoped id (HMAC-SHA256) instead of
    \\                   the raw machine id, so the real id is never exposed.
    \\  -h, --help       Show this help.
    \\
;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    var app_id: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            try write(io, .stdout(), usage);
            return;
        } else if (std.mem.eql(u8, arg, "--app") or std.mem.eql(u8, arg, "-app")) {
            i += 1;
            if (i >= args.len) fail(io, "error: --app requires an <app-id> argument\n");
            app_id = args[i];
        } else {
            fail(io, "error: unknown argument\n\n" ++ usage);
        }
    }

    const value = if (app_id) |app|
        machineid.protectedId(arena, io, app) catch |err| reportIdError(io, err)
    else
        machineid.id(arena, io) catch |err| reportIdError(io, err);

    var buf: [256]u8 = undefined;
    var stdout: Io.File.Writer = .init(.stdout(), io, &buf);
    try stdout.interface.print("{s}\n", .{value});
    try stdout.interface.flush();
}

fn reportIdError(io: Io, err: machineid.Error) noreturn {
    fail(io, switch (err) {
        error.Unavailable => "error: this machine's id is unavailable\n",
        error.NotFound => "error: could not parse the machine id from the OS\n",
        error.OutOfMemory => "error: out of memory\n",
    });
}

/// Writes `msg` to stderr and exits with a non-zero status — no stack trace,
/// as befits an expected, user-facing CLI error.
fn fail(io: Io, msg: []const u8) noreturn {
    write(io, .stderr(), msg) catch {};
    std.process.exit(1);
}

fn write(io: Io, file: Io.File, text: []const u8) !void {
    var buf: [512]u8 = undefined;
    var w: Io.File.Writer = .init(file, io, &buf);
    try w.interface.writeAll(text);
    try w.interface.flush();
}
