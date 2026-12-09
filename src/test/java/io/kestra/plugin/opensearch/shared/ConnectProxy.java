package io.kestra.plugin.opensearch.shared;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Minimal HTTP CONNECT proxy for tests: answers 407 until the expected {@code Proxy-Authorization}
 * arrives, then tunnels bytes to the requested target. Records every {@code Proxy-Authorization} seen.
 * {@code com.sun.net.httpserver.HttpServer} cannot serve CONNECT, hence the raw sockets.
 */
final class ConnectProxy implements AutoCloseable {
    private final ServerSocket serverSocket;
    private final String expectedAuthorization;
    private final List<String> proxyAuthorizations = new CopyOnWriteArrayList<>();
    private final AtomicInteger connectCount = new AtomicInteger();
    private final AtomicInteger challengeCount = new AtomicInteger();

    ConnectProxy(String expectedAuthorization) throws IOException {
        this.expectedAuthorization = expectedAuthorization;
        this.serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        var acceptor = new Thread(this::acceptLoop, "connect-proxy-acceptor");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    List<String> proxyAuthorizations() {
        return proxyAuthorizations;
    }

    int connectCount() {
        return connectCount.get();
    }

    int challengeCount() {
        return challengeCount.get();
    }

    private void acceptLoop() {
        while (!serverSocket.isClosed()) {
            try {
                var client = serverSocket.accept();
                var handler = new Thread(() -> handle(client), "connect-proxy-handler");
                handler.setDaemon(true);
                handler.start();
            } catch (IOException e) {
                return;
            }
        }
    }

    private void handle(Socket client) {
        try (client) {
            var in = client.getInputStream();
            var out = client.getOutputStream();
            while (true) {
                var head = readHead(in);
                if (head == null) {
                    return;
                }
                var lines = head.split("\r\n");
                var requestLine = lines[0].split(" ");
                String authorization = null;
                for (var line : lines) {
                    if (line.regionMatches(true, 0, "Proxy-Authorization:", 0, 20)) {
                        authorization = line.substring(20).trim();
                        proxyAuthorizations.add(authorization);
                    }
                }
                if (!"CONNECT".equals(requestLine[0])) {
                    out.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    return;
                }
                if (expectedAuthorization == null || !expectedAuthorization.equals(authorization)) {
                    challengeCount.incrementAndGet();
                    out.write(("HTTP/1.1 407 Proxy Authentication Required\r\n"
                        + "Proxy-Authenticate: Basic realm=\"test\"\r\n"
                        + "Content-Length: 0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    continue;
                }
                connectCount.incrementAndGet();
                var target = requestLine[1];
                var idx = target.lastIndexOf(':');
                try (var upstream = new Socket(target.substring(0, idx), Integer.parseInt(target.substring(idx + 1)))) {
                    out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    var back = new Thread(() -> pipe(upstream, client));
                    back.setDaemon(true);
                    back.start();
                    pipe(client, upstream);
                    back.join(1000);
                }
                return;
            }
        } catch (IOException | InterruptedException e) {
            // test proxy: a broken connection simply ends the tunnel
        }
    }

    private static void pipe(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException e) {
            // peer closed
        } finally {
            try {
                to.shutdownOutput();
            } catch (IOException e) {
                // already closed
            }
        }
    }

    private static String readHead(InputStream in) throws IOException {
        var buffer = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            buffer.write(b);
            var size = buffer.size();
            if (size >= 4) {
                var bytes = buffer.toByteArray();
                if (bytes[size - 4] == '\r' && bytes[size - 3] == '\n' && bytes[size - 2] == '\r' && bytes[size - 1] == '\n') {
                    return buffer.toString(StandardCharsets.US_ASCII);
                }
            }
        }
        return null;
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }
}
