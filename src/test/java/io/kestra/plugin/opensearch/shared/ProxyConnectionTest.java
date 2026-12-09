package io.kestra.plugin.opensearch.shared;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContextFactory;

import jakarta.inject.Inject;
import org.opensearch.client.opensearch.OpenSearchClient;
import org.opensearch.client.opensearch.core.IndexRequest;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Proxy behaviour against a plain HTTP target: a single {@link HttpServer} plays both the HTTP
 * proxy (absolute-form request lines) and the fake OpenSearch node.
 */
@KestraTest
class ProxyConnectionTest {
    private static final String CLUSTER_AUTH = basic("cluster", "cluster-pass");
    private static final String PROXY_AUTH = basic("proxy-user", "proxy-pass");

    private HttpServer server;
    private String host;
    private final AtomicInteger hits = new AtomicInteger();
    private final List<String> proxyAuthorizations = new CopyOnWriteArrayList<>();
    private final List<String> authorizations = new CopyOnWriteArrayList<>();

    @Inject
    private RunContextFactory runContextFactory;

    private static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        host = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    private void handle(HttpExchange exchange) throws IOException {
        hits.incrementAndGet();
        var proxyAuthorization = exchange.getRequestHeaders().getFirst("Proxy-Authorization");
        var authorization = exchange.getRequestHeaders().getFirst("Authorization");
        if (proxyAuthorization != null) {
            proxyAuthorizations.add(proxyAuthorization);
        }
        if (authorization != null) {
            authorizations.add(authorization);
        }

        // Proxy mode is decided from the absolute URI in the request line, which only proxied requests carry.
        if (exchange.getRequestURI().isAbsolute() && !PROXY_AUTH.equals(proxyAuthorization)) {
            reply(exchange, 407, "Proxy-Authenticate", "Basic realm=\"test\"", "proxy auth required");
            return;
        }
        if (!CLUSTER_AUTH.equals(authorization)) {
            reply(exchange, 401, "WWW-Authenticate", "Basic realm=\"test\"", "unauthorized");
            return;
        }
        var payload = """
            {"_index":"proxy","_id":"doc-1","_version":1,"result":"created","_shards":{"total":1,"successful":1,"failed":0},"_seq_no":0,"_primary_term":1}
            """.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("content-type", "application/json");
        exchange.sendResponseHeaders(201, payload.length);
        try (var output = exchange.getResponseBody()) {
            output.write(payload);
        }
    }

    private static void reply(HttpExchange exchange, int status, String header, String value, String body) throws IOException {
        var payload = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set(header, value);
        exchange.sendResponseHeaders(status, payload.length);
        try (var output = exchange.getResponseBody()) {
            output.write(payload);
        }
    }

    private OpensearchConnection connection(ProxyConfiguration proxy) {
        return connection(proxy, host);
    }

    private OpensearchConnection connection(ProxyConfiguration proxy, String clusterHost) {
        return OpensearchConnection.builder()
            .hosts(Property.ofValue(List.of(clusterHost)))
            .basicAuth(OpensearchConnection.BasicAuth.builder()
                .username(Property.ofValue("cluster"))
                .password(Property.ofValue("cluster-pass"))
                .build())
            .proxy(proxy)
            .build();
    }

    private String index(OpensearchConnection connection) throws Exception {
        try (var transport = connection.client(runContextFactory.of())) {
            return new OpenSearchClient(transport).index(IndexRequest.of(b -> b
                .index("proxy").id("doc-1").document(Map.of("name", "john")))).id();
        }
    }

    @Test
    void shouldGoThroughHttpProxyWithCredentials() throws Exception {
        var proxy = ProxyConfiguration.builder()
            .type(Property.ofValue(Proxy.Type.HTTP))
            .address(Property.ofValue("127.0.0.1"))
            .port(Property.ofValue(server.getAddress().getPort()))
            .username(Property.ofValue("proxy-user"))
            .password(Property.ofValue("proxy-pass"))
            .build();

        // target host and proxy are the same server, so the request line is what tells them apart
        assertThat(index(connection(proxy, "http://cluster.invalid:9200")), is("doc-1"));

        assertThat(proxyAuthorizations, hasItem(PROXY_AUTH));
        assertThat(authorizations, hasItem(CLUSTER_AUTH));
        assertThat(proxyAuthorizations, everyItem(not(CLUSTER_AUTH)));
    }

    @Test
    void shouldGoDirectWithoutProxy() throws Exception {
        assertThat(index(connection(null)), is("doc-1"));

        assertThat(hits.get(), greaterThan(0));
        assertThat(proxyAuthorizations, empty());
    }

    @Test
    void shouldRejectAddressWithoutPort() {
        var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.HTTP)).address(Property.ofValue("127.0.0.1")).build();

        var e = assertThrows(IllegalArgumentException.class, () -> connection(proxy).client(runContextFactory.of()));
        assertThat(e.getMessage(), is("A proxy port is required when a proxy address is set (connection.proxy.port)."));
    }

    @Test
    void shouldRejectAddressWithSchemeOrCredentials() {
        for (var address : new String[]{"http://127.0.0.1:3128", "127.0.0.1/proxy", "user:secret@127.0.0.1"}) {
            var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.HTTP)).address(Property.ofValue(address)).port(Property.ofValue(3128)).build();

            var e = assertThrows(IllegalArgumentException.class, () -> connection(proxy).client(runContextFactory.of()));
            assertThat(e.getMessage(), containsString("connection.proxy.address"));
            assertThat(e.getMessage(), not(containsString("secret")));
        }
    }

    @Test
    void shouldRejectAddressWithDirectType() {
        var proxy = ProxyConfiguration.builder().address(Property.ofValue("127.0.0.1")).port(Property.ofValue(3128)).build();

        var e = assertThrows(IllegalArgumentException.class, () -> connection(proxy).client(runContextFactory.of()));
        assertThat(e.getMessage(), containsString("`HTTP` or `SOCKS`"));
    }

    @Test
    void shouldRejectPortOutOfRange() {
        for (var port : new int[]{0, 65536}) {
            var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.HTTP)).address(Property.ofValue("127.0.0.1")).port(Property.ofValue(port)).build();

            var e = assertThrows(IllegalArgumentException.class, () -> connection(proxy).client(runContextFactory.of()));
            assertThat(e.getMessage(), containsString("between 1 and 65535"));
        }
    }

    @Test
    void shouldIgnoreProxyWithoutAddress() throws Exception {
        var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.HTTP)).build();

        assertThat(index(connection(proxy)), is("doc-1"));
    }

    @Test
    void shouldApplySocksProxy() throws Exception {
        int closedPort;
        try (var socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        var proxy = ProxyConfiguration.builder()
            .type(Property.ofValue(Proxy.Type.SOCKS))
            .address(Property.ofValue("127.0.0.1"))
            .port(Property.ofValue(closedPort))
            .build();

        assertThat(index(connection(null)), is("doc-1"));
        assertThrows(Exception.class, () -> index(connection(proxy)));
    }
}
