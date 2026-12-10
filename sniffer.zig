// Packet pipeline: one binary, two modes. Zig 0.14.
//
//   sniffer server --bind 0.0.0.0 --port 8080 --token SECRET --dir ./logs
//   sudo sniffer client --host 192.168.1.50 --port 8080 --token SECRET --name router --iface any
//
// client: runs tcpdump on all interfaces and streams the lines to the server.
// server: stores them per client per day and analyzes them (web UI at /?t=TOKEN).
// The client needs `tcpdump` and root. The server needs nothing else.
//
// Build for any target, e.g.:
//   zig build-exe sniffer.zig -O ReleaseSmall -target x86_64-linux-musl
//   ... -target aarch64-linux-musl | arm-linux-musleabi | mipsel-linux-musl
//   ... -target aarch64-macos | x86_64-macos
const std = @import("std");

const Config = struct {
    bind: []const u8 = "127.0.0.1", // server: listen address
    host: []const u8 = "127.0.0.1", // client: server address
    port: u16 = 8080,
    token: []const u8 = "",
    dir: []const u8 = "./logs", // server: log directory
    iface: []const u8 = "any", // client
    name: []const u8 = "client", // client: label shown on the server
    filter: []const u8 = "", // client: extra tcpdump filter
    tcpdump: []const u8 = "tcpdump", // client
};
var cfg = Config{};

const usage =
    \\sniffer - packet pipeline. A client sniffs traffic with tcpdump and streams it
    \\to a server, which stores the lines per client per day and analyzes them.
    \\
    \\USAGE
    \\  sniffer server [options]
    \\  sniffer client --host IP --token STR [options]
    \\  sniffer help | -h | --help
    \\
    \\SERVER OPTIONS
    \\  --bind IP       address to listen on      (default 127.0.0.1)
    \\                  use 0.0.0.0 or your LAN IP so remote clients can connect
    \\  --port N        web UI + ingest port      (default 8080)
    \\  --token STR     shared secret             (default: random, printed at start)
    \\  --dir PATH      where logs are written    (default ./logs)
    \\
    \\CLIENT OPTIONS
    \\  --host IP       server address            (default 127.0.0.1)
    \\  --port N        server port               (default 8080)
    \\  --token STR     shared secret, REQUIRED, must match the server
    \\  --name NAME     label for this client     (default "client")
    \\                  letters, digits, - and _ only, max 32 characters
    \\  --iface NAME    interface to capture      (default "any" = all interfaces)
    \\  --filter EXPR   extra tcpdump filter, ANDed with the built-in one
    \\                  e.g. --filter "host 192.168.1.50 or port 53"
    \\  --tcpdump PATH  tcpdump binary            (default "tcpdump")
    \\
    \\EXAMPLES
    \\  Server on a PC:
    \\    sniffer server --bind 0.0.0.0 --port 8080 --token SECRET --dir ./logs
    \\  Client on a router (as root), all interfaces:
    \\    sniffer client --host 192.168.1.50 --token SECRET --name router
    \\  Client on one interface, DNS only:
    \\    sniffer client --host 192.168.1.50 --token SECRET --iface br0 --filter "port 53"
    \\
    \\WEB UI
    \\  http://SERVER:PORT/?t=TOKEN   totals, clients, top talkers, live feed, logs
    \\  The server prints this URL at startup.
    \\
    \\FILES
    \\  DIR/packets_YYYY-MM-DD_NAME.log   raw tcpdump lines, one file per client per
    \\                                    day (server clock, UTC unless TZ is set).
    \\                                    Never deleted automatically.
    \\
    \\NOTES
    \\  - The client needs root and tcpdump. The server needs neither.
    \\  - The client always excludes port 22 (SSH) and the server port, otherwise
    \\    it would capture its own uploads in an endless loop.
    \\  - If the server is down, the client buffers up to 4 MB and retries every
    \\    second. Anything beyond that is dropped.
    \\  - Stats live in memory and reset when the server restarts. Logs stay on disk.
    \\  - The token is sent over plain HTTP. Use only on networks you trust.
    \\  - Only capture traffic on networks you own or have permission to monitor.
    \\
;

fn isHelp(s: []const u8) bool {
    return std.mem.eql(u8, s, "help") or std.mem.eql(u8, s, "-h") or std.mem.eql(u8, s, "--help");
}

fn parseArgs(args: []const []const u8) !void {
    var i: usize = 2;
    while (i < args.len) : (i += 2) {
        if (isHelp(args[i])) {
            try std.io.getStdOut().writeAll(usage);
            std.process.exit(0);
        }
        if (i + 1 >= args.len) return error.MissingValue;
        const k = args[i];
        const v = args[i + 1];
        if (std.mem.eql(u8, k, "--bind")) cfg.bind = v //
        else if (std.mem.eql(u8, k, "--host")) cfg.host = v //
        else if (std.mem.eql(u8, k, "--port")) cfg.port = try std.fmt.parseInt(u16, v, 10) //
        else if (std.mem.eql(u8, k, "--token")) cfg.token = v //
        else if (std.mem.eql(u8, k, "--dir")) cfg.dir = v //
        else if (std.mem.eql(u8, k, "--iface")) cfg.iface = v //
        else if (std.mem.eql(u8, k, "--name")) cfg.name = v //
        else if (std.mem.eql(u8, k, "--filter")) cfg.filter = v //
        else if (std.mem.eql(u8, k, "--tcpdump")) cfg.tcpdump = v //
        else return error.UnknownOption;
    }
}

fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32) return false;
    for (s) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return false;
    }
    return true;
}

fn today(buf: *[10]u8) []const u8 {
    const secs: u64 = @intCast(std.time.timestamp());
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}", .{
        yd.year, md.month.numeric(), md.day_index + 1,
    }) catch unreachable;
}

// ───────────────────────── CLIENT ─────────────────────────

var buf_mutex = std.Thread.Mutex{};
var pending = std.ArrayList(u8).init(std.heap.page_allocator);
const max_pending = 4 * 1024 * 1024; // drop backlog beyond this if server is unreachable

fn pump(f: std.fs.File) void {
    var br = std.io.bufferedReader(f.reader());
    const r = br.reader();
    var lb: [4096]u8 = undefined;
    while (true) {
        const maybe = r.readUntilDelimiterOrEof(&lb, '\n') catch |e| {
            if (e == error.StreamTooLong) continue;
            return;
        };
        const line = maybe orelse return;
        buf_mutex.lock();
        defer buf_mutex.unlock();
        if (pending.items.len > max_pending) pending.clearRetainingCapacity();
        pending.appendSlice(line) catch {};
        pending.append('\n') catch {};
    }
}

fn sendBatch(gpa: std.mem.Allocator, data: []const u8) !void {
    const stream = try std.net.tcpConnectToHost(gpa, cfg.host, cfg.port);
    defer stream.close();
    var hb: [512]u8 = undefined;
    const h = try std.fmt.bufPrint(
        &hb,
        "POST /ingest?t={s}&host={s} HTTP/1.1\r\nHost: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ cfg.token, cfg.name, cfg.host, data.len },
    );
    try stream.writeAll(h);
    try stream.writeAll(data);
    var rb: [32]u8 = undefined;
    const n = try stream.read(&rb);
    if (!std.mem.startsWith(u8, rb[0..n], "HTTP/1.1 200")) return error.Rejected;
}

fn senderLoop() void {
    const gpa = std.heap.page_allocator;
    while (true) {
        std.time.sleep(std.time.ns_per_s);
        buf_mutex.lock();
        const batch = gpa.dupe(u8, pending.items) catch {
            buf_mutex.unlock();
            continue;
        };
        buf_mutex.unlock();

        if (batch.len > 0) {
            if (sendBatch(gpa, batch)) |_| {
                buf_mutex.lock();
                const n = @min(batch.len, pending.items.len);
                pending.replaceRange(0, n, &[_]u8{}) catch {};
                buf_mutex.unlock();
            } else |_| {} // keep data, retry next second
        }
        gpa.free(batch);
    }
}

fn runClient() !void {
    const gpa = std.heap.page_allocator;
    const err = std.io.getStdErr().writer();
    if (cfg.token.len == 0) {
        try err.writeAll("client needs --token\n");
        return error.NoToken;
    }
    if (!validName(cfg.name)) {
        try err.writeAll("--name: letters, digits, - and _ only (max 32)\n");
        return error.BadName;
    }

    // exclude SSH and our own upload traffic, or the client would sniff itself forever
    const expr = if (cfg.filter.len > 0)
        try std.fmt.allocPrint(gpa, "not port 22 and not port {d} and ({s})", .{ cfg.port, cfg.filter })
    else
        try std.fmt.allocPrint(gpa, "not port 22 and not port {d}", .{cfg.port});

    const t = try std.Thread.spawn(.{}, senderLoop, .{});
    t.detach();

    try err.print("streaming {s} -> {s}:{d} as '{s}'\n", .{ cfg.iface, cfg.host, cfg.port, cfg.name });
    while (true) {
        const argv = [_][]const u8{ cfg.tcpdump, "-i", cfg.iface, "-n", "-l", "-e", "-tttt", expr };
        var child = std.process.Child.init(&argv, gpa);
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Inherit;
        child.spawn() catch |e| {
            try err.print("cannot start tcpdump: {s}\n", .{@errorName(e)});
            std.time.sleep(5 * std.time.ns_per_s);
            continue;
        };
        pump(child.stdout.?);
        _ = child.wait() catch {};
        std.time.sleep(3 * std.time.ns_per_s); // tcpdump exited: restart
    }
}

// ───────────────────────── SERVER: STATS ─────────────────────────

var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
var mutex = std.Thread.Mutex{};

var m_iface: std.StringHashMap(u64) = undefined;
var m_proto: std.StringHashMap(u64) = undefined;
var m_src: std.StringHashMap(u64) = undefined;
var m_dst: std.StringHashMap(u64) = undefined;
var m_port: std.StringHashMap(u64) = undefined;
const Client = struct { packets: u64, last: i64 };
var clients: std.StringHashMap(Client) = undefined;

var total_packets: u64 = 0;
var total_bytes: u64 = 0;

const ring_size = 200;
var ring: [ring_size][240]u8 = undefined;
var ring_len = [_]u16{0} ** ring_size;
var ring_next: usize = 0;
var ring_count: usize = 0;

fn pushRecent(line: []const u8) void {
    const l = @min(line.len, 240);
    @memcpy(ring[ring_next][0..l], line[0..l]);
    ring_len[ring_next] = @intCast(l);
    ring_next = (ring_next + 1) % ring_size;
    if (ring_count < ring_size) ring_count += 1;
}

fn bump(map: *std.StringHashMap(u64), key: []const u8) void {
    if (map.getPtr(key)) |p| {
        p.* += 1;
    } else if (map.count() < 5000) { // cap memory against floods of unique keys
        const k = arena_state.allocator().dupe(u8, key) catch return;
        map.put(k, 1) catch {};
    }
}

const Parsed = struct {
    iface: []const u8,
    proto: []const u8,
    src: []const u8,
    dst: []const u8,
    dport: []const u8,
    bytes: u64,
};

fn splitPort(tok: []const u8) struct { host: []const u8, port: []const u8 } {
    var dots: usize = 0;
    for (tok) |c| {
        if (c == '.') dots += 1;
    }
    const v6 = std.mem.indexOfScalar(u8, tok, ':') != null;
    const has = if (v6) dots >= 1 else dots == 4;
    if (!has) return .{ .host = tok, .port = "" };
    const i = std.mem.lastIndexOfScalar(u8, tok, '.').?;
    return .{ .host = tok[0..i], .port = tok[i + 1 ..] };
}

// Best-effort parser for `tcpdump -i any -n -e -tttt` lines, e.g.
// 2026-12-08 14:03:21.123456 br0  In  ... ethertype IPv4 (0x0800), length 76: 1.2.3.4.5555 > 5.6.7.8.443: Flags [P.], ...
fn parse(line: []const u8) ?Parsed {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    _ = it.next() orelse return null; // date
    _ = it.next() orelse return null; // time
    var iface = it.next() orelse return null;
    if (std.mem.indexOfScalar(u8, iface, ':') != null) iface = "-"; // MAC, not an interface name

    const li = std.mem.indexOf(u8, line, ", length ") orelse return null;
    var j = li + 9;
    const ns = j;
    while (j < line.len and std.ascii.isDigit(line[j])) j += 1;
    const bytes = std.fmt.parseInt(u64, line[ns..j], 10) catch 0;
    if (j >= line.len or line[j] != ':') return null;

    var rest = line[j + 1 ..];
    while (rest.len > 0 and rest[0] == ' ') rest = rest[1..];
    if (std.mem.startsWith(u8, rest, "IP6 ")) rest = rest[4..] //
    else if (std.mem.startsWith(u8, rest, "IP ")) rest = rest[3..];

    var out = Parsed{ .iface = iface, .proto = "other", .src = "", .dst = "", .dport = "", .bytes = bytes };
    if (std.mem.startsWith(u8, rest, "ARP")) {
        out.proto = "ARP";
        return out;
    }
    const gt = std.mem.indexOf(u8, rest, " > ") orelse return out;
    const after = rest[gt + 3 ..];
    const colon = std.mem.indexOf(u8, after, ": ") orelse return out;
    const s = splitPort(rest[0..gt]);
    const d = splitPort(after[0..colon]);
    const tail = after[colon + 2 ..];

    out.src = s.host;
    out.dst = d.host;
    out.dport = d.port;
    out.proto = if (std.mem.startsWith(u8, tail, "Flags")) "TCP" //
    else if (std.mem.startsWith(u8, tail, "UDP")) "UDP" //
    else if (std.mem.startsWith(u8, tail, "ICMP6")) "ICMP6" //
    else if (std.mem.startsWith(u8, tail, "ICMP")) "ICMP" //
    else "other";
    return out;
}

fn record(line: []const u8) void {
    total_packets += 1;
    const p = parse(line) orelse return;
    total_bytes += p.bytes;
    bump(&m_iface, p.iface);
    bump(&m_proto, p.proto);
    if (p.src.len > 0) {
        bump(&m_src, p.src);
        bump(&m_dst, p.dst);
    }
    if (p.dport.len > 0) {
        var kb: [40]u8 = undefined;
        if (std.fmt.bufPrint(&kb, "{s}/{s}", .{ p.proto, p.dport })) |k| bump(&m_port, k) else |_| {}
    }
}

fn ingest(host: []const u8, body: []const u8) !void {
    var db: [10]u8 = undefined;
    const day = today(&db);
    var pb: [512]u8 = undefined;
    const path = try std.fmt.bufPrint(&pb, "{s}/packets_{s}_{s}.log", .{ cfg.dir, day, host });
    {
        const f = try std.fs.cwd().createFile(path, .{ .truncate = false });
        defer f.close();
        try f.seekFromEnd(0);
        try f.writeAll(body);
    }

    mutex.lock();
    defer mutex.unlock();
    var cnt: u64 = 0;
    var it = std.mem.splitScalar(u8, body, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        cnt += 1;
        pushRecent(line);
        record(line);
    }
    const now = std.time.timestamp();
    if (clients.getPtr(host)) |c| {
        c.packets += cnt;
        c.last = now;
    } else if (clients.count() < 100) {
        const k = try arena_state.allocator().dupe(u8, host);
        try clients.put(k, .{ .packets = cnt, .last = now });
    }
}

// ───────────────────────── SERVER: HTTP ─────────────────────────

const max_body = 8 * 1024 * 1024;

fn send(s: std.net.Stream, status: []const u8, ctype: []const u8, body: []const u8) !void {
    var hb: [256]u8 = undefined;
    const h = try std.fmt.bufPrint(
        &hb,
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, ctype, body.len },
    );
    try s.writeAll(h);
    try s.writeAll(body);
}

fn writeEsc(w: anytype, s: []const u8) !void {
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        0...31, 127...255 => try w.writeByte('?'),
        else => try w.writeByte(c),
    };
}

const Entry = struct { k: []const u8, n: u64 };
fn byN(_: void, a: Entry, b: Entry) bool {
    return a.n > b.n;
}

fn writeTop(gpa: std.mem.Allocator, w: anytype, name: []const u8, map: *std.StringHashMap(u64)) !void {
    var list = std.ArrayList(Entry).init(gpa);
    defer list.deinit();
    var it = map.iterator();
    while (it.next()) |e| try list.append(.{ .k = e.key_ptr.*, .n = e.value_ptr.* });
    std.mem.sort(Entry, list.items, {}, byN);
    try w.print(",\"{s}\":[", .{name});
    for (list.items[0..@min(10, list.items.len)], 0..) |e, i| {
        if (i > 0) try w.writeAll(",");
        try w.writeAll("{\"k\":\"");
        try writeEsc(w, e.k);
        try w.print("\",\"n\":{d}}}", .{e.n});
    }
    try w.writeAll("]");
}

fn sendStats(s: std.net.Stream) !void {
    const gpa = std.heap.page_allocator;
    var out = std.ArrayList(u8).init(gpa);
    defer out.deinit();
    const w = out.writer();
    {
        mutex.lock();
        defer mutex.unlock();
        try w.print("{{\"packets\":{d},\"bytes\":{d}", .{ total_packets, total_bytes });
        try writeTop(gpa, w, "ifaces", &m_iface);
        try writeTop(gpa, w, "protos", &m_proto);
        try writeTop(gpa, w, "src", &m_src);
        try writeTop(gpa, w, "dst", &m_dst);
        try writeTop(gpa, w, "ports", &m_port);

        try w.writeAll(",\"clients\":[");
        const now = std.time.timestamp();
        var it = clients.iterator();
        var first = true;
        while (it.next()) |e| {
            if (!first) try w.writeAll(",");
            first = false;
            try w.print("{{\"host\":\"{s}\",\"packets\":{d},\"ago\":{d}}}", .{ e.key_ptr.*, e.value_ptr.packets, now - e.value_ptr.last });
        }
        try w.writeAll("],\"recent\":[");
        var i: usize = 0;
        while (i < ring_count) : (i += 1) {
            const idx = (ring_next + ring_size - ring_count + i) % ring_size;
            if (i > 0) try w.writeAll(",");
            try w.writeAll("\"");
            try writeEsc(w, ring[idx][0..ring_len[idx]]);
            try w.writeAll("\"");
        }
        try w.writeAll("]}");
    }
    try send(s, "200 OK", "application/json", out.items);
}

fn sendFiles(s: std.net.Stream) !void {
    const gpa = std.heap.page_allocator;
    var out = std.ArrayList(u8).init(gpa);
    defer out.deinit();
    const w = out.writer();
    try w.writeAll("{\"files\":[");
    var dir = try std.fs.cwd().openDir(cfg.dir, .{ .iterate = true });
    defer dir.close();
    var it = dir.iterate();
    var first = true;
    while (try it.next()) |e| {
        if (e.kind != .file) continue;
        const st = try dir.statFile(e.name);
        if (!first) try w.writeAll(",");
        first = false;
        try w.writeAll("{\"name\":\"");
        try writeEsc(w, e.name);
        try w.print("\",\"size\":{d}}}", .{st.size});
    }
    try w.writeAll("]}");
    try send(s, "200 OK", "application/json", out.items);
}

fn sendLog(s: std.net.Stream, name: []const u8, full: bool) !void {
    if (!std.mem.startsWith(u8, name, "packets_") or
        std.mem.indexOfAny(u8, name, "/\\") != null or
        std.mem.indexOf(u8, name, "..") != null)
        return send(s, "400 Bad Request", "text/plain", "bad name");

    var dir = try std.fs.cwd().openDir(cfg.dir, .{});
    defer dir.close();
    const f = dir.openFile(name, .{}) catch
        return send(s, "404 Not Found", "text/plain", "not found");
    defer f.close();

    const size = (try f.stat()).size;
    const start: u64 = if (full) 0 else size -| 65536;
    try f.seekTo(start);

    var hb: [256]u8 = undefined;
    const h = try std.fmt.bufPrint(
        &hb,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{size - start},
    );
    try s.writeAll(h);

    var buf: [16384]u8 = undefined;
    var left = size - start;
    while (left > 0) {
        const n = try f.read(buf[0..@min(buf.len, left)]);
        if (n == 0) break;
        try s.writeAll(buf[0..n]);
        left -= n;
    }
}

fn queryParam(q: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |kv| {
        if (kv.len > key.len and std.mem.startsWith(u8, kv, key) and kv[key.len] == '=')
            return kv[key.len + 1 ..];
    }
    return null;
}

fn contentLength(head: []const u8) usize {
    const i = std.ascii.indexOfIgnoreCase(head, "content-length:") orelse return 0;
    var j = i + 15;
    while (j < head.len and head[j] == ' ') j += 1;
    var e = j;
    while (e < head.len and std.ascii.isDigit(head[e])) e += 1;
    return std.fmt.parseInt(usize, head[j..e], 10) catch 0;
}

fn handle(s: std.net.Stream) !void {
    const gpa = std.heap.page_allocator;
    var hbuf: [8192]u8 = undefined;
    var n: usize = 0;
    var head_end: usize = 0;
    while (true) {
        if (n == hbuf.len) return send(s, "431 Header Too Large", "text/plain", "headers too large");
        const r = try s.read(hbuf[n..]);
        if (r == 0) return;
        n += r;
        if (std.mem.indexOf(u8, hbuf[0..n], "\r\n\r\n")) |i| {
            head_end = i + 4;
            break;
        }
    }
    const head = hbuf[0..head_end];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse return;

    var parts = std.mem.splitScalar(u8, head[0..line_end], ' ');
    const method = parts.next() orelse return;
    const target = parts.next() orelse return;
    var tq = std.mem.splitScalar(u8, target, '?');
    const path = tq.next() orelse return;
    const query = tq.rest();

    const tok = queryParam(query, "t") orelse "";
    if (!std.mem.eql(u8, tok, cfg.token))
        return send(s, "401 Unauthorized", "text/plain", "add ?t=TOKEN to the URL");

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/ingest")) {
        const host = queryParam(query, "host") orelse "client";
        if (!validName(host)) return send(s, "400 Bad Request", "text/plain", "bad host");
        const clen = contentLength(head);
        if (clen > max_body) return send(s, "413 Payload Too Large", "text/plain", "too big");

        var body = std.ArrayList(u8).init(gpa);
        defer body.deinit();
        try body.appendSlice(hbuf[head_end..n]);
        while (body.items.len < clen) {
            var tmp: [8192]u8 = undefined;
            const r = try s.read(&tmp);
            if (r == 0) return;
            try body.appendSlice(tmp[0..r]);
        }
        ingest(host, body.items[0..@min(clen, body.items.len)]) catch
            return send(s, "500 Internal Server Error", "text/plain", "write failed");
        return send(s, "200 OK", "text/plain", "ok");
    }

    if (std.mem.eql(u8, path, "/")) return send(s, "200 OK", "text/html", page);
    if (std.mem.eql(u8, path, "/api/stats")) return sendStats(s);
    if (std.mem.eql(u8, path, "/api/files")) return sendFiles(s);
    if (std.mem.startsWith(u8, path, "/log/"))
        return sendLog(s, path[5..], queryParam(query, "full") != null);
    return send(s, "404 Not Found", "text/plain", "not found");
}

fn serve(conn: std.net.Server.Connection) void {
    defer conn.stream.close();
    handle(conn.stream) catch {};
}

fn runServer() !void {
    const alloc = std.heap.page_allocator;
    const a = arena_state.allocator();
    m_iface = std.StringHashMap(u64).init(a);
    m_proto = std.StringHashMap(u64).init(a);
    m_src = std.StringHashMap(u64).init(a);
    m_dst = std.StringHashMap(u64).init(a);
    m_port = std.StringHashMap(u64).init(a);
    clients = std.StringHashMap(Client).init(a);

    if (cfg.token.len == 0) {
        var r: [6]u8 = undefined;
        std.crypto.random.bytes(&r);
        cfg.token = try std.fmt.allocPrint(alloc, "{x}", .{std.fmt.fmtSliceHexLower(&r)});
    }
    try std.fs.cwd().makePath(cfg.dir);

    const addr = try std.net.Address.parseIp(cfg.bind, cfg.port);
    var server = try addr.listen(.{ .reuse_address = true });
    defer server.deinit();
    try std.io.getStdErr().writer().print(
        "Open http://{s}:{d}/?t={s}\nClients: sniffer client --host <this-ip> --port {d} --token {s}\n",
        .{ cfg.bind, cfg.port, cfg.token, cfg.port, cfg.token },
    );

    while (true) {
        const conn = server.accept() catch continue;
        const t = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, serve, .{conn}) catch {
            conn.stream.close();
            continue;
        };
        t.detach();
    }
}

pub fn main() !void {
    const args = try std.process.argsAlloc(std.heap.page_allocator);
    const err = std.io.getStdErr();
    if (args.len < 2) {
        try err.writeAll(usage);
        std.process.exit(1);
    }
    if (isHelp(args[1])) {
        try std.io.getStdOut().writeAll(usage);
        return;
    }
    parseArgs(args) catch |e| {
        try err.writer().print("error: {s} (run 'sniffer help' for usage)\n", .{@errorName(e)});
        std.process.exit(1);
    };
    if (std.mem.eql(u8, args[1], "server")) return runServer();
    if (std.mem.eql(u8, args[1], "client")) return runClient();
    try err.writeAll(usage);
    std.process.exit(1);
}

const page =
    \\<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
    \\<title>Packet Analyzer</title>
    \\<body style="font-family:sans-serif;max-width:700px;margin:auto;padding:1em">
    \\<h2>Packet Analyzer</h2>
    \\<p id=sum>...</p><p id=cl></p>
    \\<div id=tops></div>
    \\<h3>Live (latest 40)</h3>
    \\<pre id=rc style="overflow:auto;max-height:40vh;font-size:10px"></pre>
    \\<h3>Logs</h3><ul id=fl></ul>
    \\<pre id=v style="overflow:auto;max-height:50vh;font-size:10px"></pre>
    \\<script>
    \\const t=new URLSearchParams(location.search).get('t')||'';
    \\const esc=s=>String(s).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
    \\const tbl=(h,a)=>`<h4>${h}</h4><table>`+a.map(x=>`<tr><td>${esc(x.k)}</td><td style="padding-left:1em">${x.n}</td></tr>`).join('')+`</table>`;
    \\async function load(){
    \\ const j=await (await fetch('/api/stats?t='+t)).json();
    \\ sum.textContent=`${j.packets} packets, ${(j.bytes/1048576).toFixed(1)} MB`;
    \\ cl.textContent='Clients: '+(j.clients.map(c=>`${c.host} (${c.packets} pkts, ${c.ago}s ago)`).join(', ')||'none yet');
    \\ tops.innerHTML=tbl('Interfaces',j.ifaces)+tbl('Protocols',j.protos)+tbl('Top sources',j.src)+tbl('Top destinations',j.dst)+tbl('Top ports',j.ports);
    \\ rc.textContent=j.recent.slice(-40).reverse().join('\n');
    \\ const f=await (await fetch('/api/files?t='+t)).json();
    \\ fl.innerHTML=f.files.map(x=>`<li>${esc(x.name)} (${(x.size/1048576).toFixed(1)} MB)
    \\  <a href="#" onclick="view('${esc(x.name)}');return false">tail</a>
    \\  <a href="/log/${esc(x.name)}?full=1&t=${t}">download</a></li>`).join('');
    \\}
    \\async function view(n){v.textContent=await (await fetch('/log/'+n+'?t='+t)).text();}
    \\load();setInterval(load,3000);
    \\</script>
;
