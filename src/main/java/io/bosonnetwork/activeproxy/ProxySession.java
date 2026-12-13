/*
 * Copyright (c) 2023 -      bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package io.bosonnetwork.activeproxy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetClientOptions;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.SocketAddress;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.CryptoContext;
import io.bosonnetwork.Id;
import io.bosonnetwork.Node;
import io.bosonnetwork.PeerInfo;
import io.bosonnetwork.crypto.CryptoBox;
import io.bosonnetwork.crypto.CryptoException;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.utils.MonotonicClock;
import io.bosonnetwork.vertx.VertxContext;

class ProxySession {
	// The super node serves every named endpoint over HTTPS, terminating TLS in its reverse proxy;
	// the name it hands back carries no scheme of its own.
	private static final String NAMED_ENDPOINT_SCHEME = "https";

	private static final int PERIODIC_CHECK_INTERVAL = 15 * 1000;       // 15 seconds
	private static final int IDLE_CHECK_INTERVAL = 60 * 1000;           // 1 minute
	private static final int STOP_DELAY = 5 * 1000;                     // 5 seconds
	private static final int RE_ANNOUNCE_INTERVAL = 60 * 60 * 1000;     // 60 minutes
	private static final int MAX_IDLE_TIME = 5 * 60 * 1000;             // 5 minutes
	private static final int PROXY_SOCKET_CONNECT_TIMEOUT = 16000;      // 16 seconds
	private static final int PROXY_SOCKET_IDLE_TIMEOUT = 120;           // 120 seconds
	private static final int UPSTREAM_SOCKET_CONNECT_TIMEOUT = 8000;    // 8 seconds
	private static final int UPSTREAM_SOCKET_IDLE_TIMEOUT = 60;         // 60 seconds
	private static final int SEND_BUFFER_SIZE = 0x7FFF;
	private static final int RECEIVE_BUFFER_SIZE = 0x7FFF - Packet.HEADER_BYTES - CryptoBox.Nonce.BYTES - CryptoBox.MAC_BYTES;
	private static final long NO_TIMER = -1L;

	private final VertxContext context;
	private final Id servicePeerId;

	private final @Nullable Node node;
	private final Configuration config;

	private final Id userId;
	private final CryptoIdentity deviceIdentity;
	private @Nullable SocketAddress serviceAddress;
	private final SocketAddress upstreamAddress;

	private volatile boolean nameAccessEnabled;
	private volatile @Nullable String endpoint;
	private volatile @Nullable String namedEndpoint;
	private @Nullable PeerInfo peerInfo;

	// Proxy and upstream with different buffer size, so should not share the same NetClient
	private @Nullable NetClient proxyClient;
	private @Nullable NetClient upstreamClient;
	private CryptoBox.@Nullable KeyPair clientSessionKeyPair;
	private final CryptoContext peerContext;
	private @Nullable CryptoContext sessionContext;

	private final ProxyConnectionHandler connectionHandler;

	private volatile @Nullable ConnectionStatusListener connectionStatusListener;

	private volatile boolean connected;
	private long nextConnectionId;
	private int maxConnections;
	private int connectFailures;
	private int pendingConnects;	// connections currently being dialed but not yet established
	private final ConnectionRegistry<ProxyConnection> connections;

	private long periodicCheckTimer = NO_TIMER;
	private long reconnectTimer = NO_TIMER;
	private long danglingTimer = NO_TIMER;
	private volatile boolean running;
	private @Nullable Future<Void> stopFuture;
	private long danglingTimestamp;
	private long idleTimestamp;
	private long lastAnnounceTimestamp;
	private long lastIdleCheckTimestamp;

	private static final Logger log = LoggerFactory.getLogger(ProxySession.class);

	protected ProxySession(VertxContext context, @Nullable Node node, Configuration config) {
		this.context = Objects.requireNonNull(context, "context");
		if (node == null && config.getServiceHost() == null)
			throw new IllegalArgumentException("Either node or service host must be specified");

		this.node = node;
		this.config = config;

		this.userId = config.getUserId();
		byte[] devicePrivateKey = config.getDeviceKey().privateKey().bytes();
		try {
			this.deviceIdentity = new CryptoIdentity(devicePrivateKey);
		} finally {
			Arrays.fill(devicePrivateKey, (byte) 0);
		}
		this.servicePeerId = config.getServicePeerId();
		this.upstreamAddress = SocketAddress.inetSocketAddress(config.getUpstreamPort(), config.getUpstreamHost());

		this.nextConnectionId = 0;
		this.maxConnections = 1;
		this.connections = new ConnectionRegistry<>();
		this.connected = false;
		this.connectFailures = 0;
		this.pendingConnects = 0;

		this.running = false;

		try {
			this.peerContext = deviceIdentity.createCryptoContext(servicePeerId);
		} catch (CryptoException e) {
			log.error("Failed to create peer crypto context", e);
			throw new IllegalArgumentException("Invalid config, failed to create peer context", e);
		}

		this.connectionHandler = new ProxyConnectionHandler() {
			@Override
			public void challenge(ProxyConnection connection, byte[] challenge) {
				connectionChallengeHandler(connection, challenge);
			}

			@Override
			public CryptoContext authenticated(ProxyConnection connection, CryptoBox.PublicKey serverSessionPk,
											   int maxConnections, boolean nameAccess,
											   String endpoint, @Nullable String namedEndpoint) {
				return authenticatedHandler(connection, serverSessionPk, maxConnections, nameAccess, endpoint, namedEndpoint);
			}

			@Override
			public void open(ProxyConnection connection) {
				connectionOpenHandler(connection);
			}

			@Override
			public void close(ProxyConnection connection) {
				connectionClosedHandler(connection);
			}

			@Override
			public void idle(ProxyConnection connection) {
				connectionIdleHandler(connection);
			}

			@Override
			public void busy(ProxyConnection connection) {
				connectionBusyHandler(connection);
			}

			@Override
			public boolean allow(InetAddress clientAddress, int clientPort) {
				return true;
			}

			@Override
			public Future<NetSocket> connectUpstream() {
				if (!running || upstreamClient == null)
					return context.failedFuture("Proxy session is not running");
				return context.onContext(upstreamClient.connect(upstreamAddress));
			}
		};
	}

	public boolean isRunning() {
		return running;
	}

	public boolean isConnected() {
		return connected;
	}

	public String getEndpoint() {
		String endpoint = this.endpoint;
		if (!connected || endpoint == null)
			throw new IllegalStateException("Session is not connected");
		return endpoint;
	}

	public @Nullable String getNamedEndpoint() {
		String namedEndpoint = this.namedEndpoint;
		if (!connected)
			throw new IllegalStateException("Session is not connected");

		return namedEndpoint;
	}

	public boolean isNameAccessEnabled() {
		return nameAccessEnabled;
	}

	public void setConnectionListener(@Nullable ConnectionStatusListener listener) {
		this.connectionStatusListener = listener;
	}

	Future<Void> start() {
		return context.call(() -> {
			if (stopFuture != null)
				return context.failedFuture(new IllegalStateException("Proxy session is stopped"));
			if (running)
				return context.succeededFuture();

			Vertx vertx = context.vertx();
			proxyClient = vertx.createNetClient(new NetClientOptions()
					.setSsl(false)
					.setConnectTimeout(PROXY_SOCKET_CONNECT_TIMEOUT)
					.setTcpKeepAlive(true)
					.setIdleTimeout(PROXY_SOCKET_IDLE_TIMEOUT)
					.setIdleTimeoutUnit(TimeUnit.SECONDS)
					.setSendBufferSize(SEND_BUFFER_SIZE));

			upstreamClient = vertx.createNetClient(new NetClientOptions()
					.setSsl(false)
					.setConnectTimeout(UPSTREAM_SOCKET_CONNECT_TIMEOUT)
					.setTcpKeepAlive(true)
					.setIdleTimeout(UPSTREAM_SOCKET_IDLE_TIMEOUT)
					.setIdleTimeoutUnit(TimeUnit.SECONDS)
					.setReceiveBufferSize(RECEIVE_BUFFER_SIZE));

			lastIdleCheckTimestamp = MonotonicClock.elapsedMillis();
			periodicCheckTimer = context.setPeriodic(PERIODIC_CHECK_INTERVAL, this::periodicCheck);

			running = true;
			return connect().andThen(ar -> {
				if (ar.succeeded()) {
					if (running)
						log.debug("Proxy session {} started", servicePeerId);
				} else {
					running = false;
					cancelTimers();
					log.error("Proxy session {} failed to start", servicePeerId, ar.cause());
				}
			});
		});
	}

	Future<Void> stop() {
		return context.call(() -> {
			if (stopFuture != null)
				return stopFuture;

			log.debug("Stopping proxy session {}", servicePeerId);
			running = false;
			cancelTimers();

			List.copyOf(connections.connections()).forEach(c -> c.close(true));
			connections.clear();

			if (connected) {
				connected = false;
				endpoint = null;
				namedEndpoint = null;
				ConnectionStatusListener listener = connectionStatusListener;
				if (listener != null)
					context.defer(listener::disconnected);
			}
			connectionStatusListener = null;

			NetClient proxy = this.proxyClient;
			NetClient upstream = this.upstreamClient;
			this.proxyClient = null;
			this.upstreamClient = null;

			List<Future<Void>> closeFutures = new ArrayList<>(2);
			if (proxy != null)
				closeFutures.add(proxy.close());
			if (upstream != null)
				closeFutures.add(upstream.close());

			Future<Void> closing = closeFutures.isEmpty()
					? context.succeededFuture()
					: context.onContext(Future.join(closeFutures)).mapEmpty();

			stopFuture = closing.andThen(ar -> {
				destroyCrypto();
				if (ar.succeeded())
					log.debug("Proxy session {} stopped", servicePeerId);
				else
					log.error("Proxy session {} failed to stop", servicePeerId, ar.cause());
			});
			return stopFuture;
		});
	}

	private void destroyCrypto() {
		if (sessionContext != null) {
			sessionContext.close();
			sessionContext = null;
		}

		peerContext.close();

		if (clientSessionKeyPair != null) {
			clientSessionKeyPair.privateKey().destroy();
			clientSessionKeyPair = null;
		}

		deviceIdentity.destroy();
	}

	private void cancelTimers() {
		if (periodicCheckTimer != NO_TIMER) {
			context.cancelTimer(periodicCheckTimer);
			periodicCheckTimer = NO_TIMER;
		}
		cancelReconnectTimer();
		cancelDanglingTimer();
	}

	private void cancelReconnectTimer() {
		if (reconnectTimer != NO_TIMER) {
			context.cancelTimer(reconnectTimer);
			reconnectTimer = NO_TIMER;
		}
	}

	private void cancelDanglingTimer() {
		if (danglingTimer != NO_TIMER) {
			context.cancelTimer(danglingTimer);
			danglingTimer = NO_TIMER;
		}
	}

	private void periodicCheck(@SuppressWarnings("unused") long timerId) {
		tryCloseIdleConnections();
		healthCheck();
		tryAnnouncePeer();
	}

	private void tryCloseIdleConnections() {
		long now = MonotonicClock.elapsedMillis();
		if (now - lastIdleCheckTimestamp < IDLE_CHECK_INTERVAL)
			return;

		lastIdleCheckTimestamp = now;
		log.info("STATUS: session={}, connections={}, inFlight={}, idleTime={}",
				servicePeerId, connections.size(), connections.inFlight(),
				idleTimestamp == 0 ? 0 : Duration.ofMillis(now - idleTimestamp));

		if (connections.inFlight() != 0 || idleTimestamp == 0 || connections.size() <= 1 || now - idleTimestamp < MAX_IDLE_TIME)
			return;

		log.info("Session {} closing the idle connections...", servicePeerId);
		// All connections are idle here (inFlight == 0); keep one and close the rest.
		List<ProxyConnection> idle = List.copyOf(connections.connections());
		for (int i = 1; i < idle.size(); i++) {
			ProxyConnection c = idle.get(i);
			connections.remove(c);
			c.close(true);
		}
	}

	private void healthCheck() {
		List<ProxyConnection> cs = List.copyOf(connections.connections());
		cs.forEach(ProxyConnection::healthCheck);
	}

	private void tryAnnouncePeer() {
		long now = MonotonicClock.elapsedMillis();
		if (node == null || peerInfo == null || now - lastAnnounceTimestamp < RE_ANNOUNCE_INTERVAL)
			return;

		log.info("Session {} announcing peer info {} ...", servicePeerId, peerInfo);
		// Claim the interval before the announce is dispatched: the periodic check runs while the
		// announce is still in flight and would otherwise fire a duplicate on every tick.
		lastAnnounceTimestamp = now;
		context.toFuture(node.announcePeer(peerInfo)).onComplete(ar -> {
			if (ar.succeeded()) {
				log.info("Session {} peer info announced", servicePeerId);
			} else {
				log.error("Session {} failed to announce peer info", servicePeerId, ar.cause());
				// retry after 1 minute
				lastAnnounceTimestamp = now - RE_ANNOUNCE_INTERVAL + 60000;
			}
		});
	}

	private void reset() {
		connected = false;
		endpoint = null;
		namedEndpoint = null;
		danglingTimestamp = 0;
		cancelDanglingTimer();
	}

	private boolean needsNewConnection() {
		if (!running || danglingTimestamp != 0)
			return false;

		// Count in-flight dials against the ceiling so concurrent busy/close handlers cannot
		// over-provision past maxConnections while a CONNECT is still pending.
		if (connections.size() + pendingConnects >= maxConnections)
			return false;

		// A new connection is needed only when there is no idle (or pending) spare ready to serve the
		// next CONNECT. Idle established = connections.size() - inFlight; pending dials will become
		// idle once established.
		int spares = (connections.size() - connections.inFlight()) + pendingConnects;
		return spares == 0;
	}

	private Future<SocketAddress> resolveServicePeer() {
		if (config.getServiceHost() == null || config.getServicePort() == 0) {
			Node node = requireInitialized(this.node, "node");
			log.info("Looking up service peer {} ...", config.getServicePeerId());
			return context.toFuture(node.findPeer(config.getServicePeerId())).compose(p -> {
				if (p.isEmpty()) {
					log.error("Service peer not found {}", config.getServicePeerId());
					return context.failedFuture("Service peer not found: " + config.getServicePeerId());
				}

				PeerInfo peer = p.get();
				InetSocketAddress endpoint;
				try {
					endpoint = Configuration.parseServiceEndpoint(peer.getEndpoint());
				} catch (IllegalArgumentException e) {
					log.error("Service peer endpoint {} is invalid", peer.getEndpoint());
					return context.failedFuture("Service peer endpoint is invalid: " + peer.getEndpoint());
				}

				SocketAddress addr = SocketAddress.inetSocketAddress(endpoint.getPort(), endpoint.getHostString());
				return context.succeededFuture(addr);
			});
		} else {
			SocketAddress addr = SocketAddress.inetSocketAddress(config.getServicePort(), config.getServiceHost());
			return context.succeededFuture(addr);
		}
	}

	private Future<Void> connect() {
		// Count this dial as pending until it settles, so needsNewConnection() won't launch a
		// redundant CONNECT (or exceed maxConnections) while it is in flight.
		pendingConnects++;
		return resolveServicePeer().compose(addr -> {
			if (!running || proxyClient == null)
				return context.failedFuture("Proxy session is not running");
			this.serviceAddress = addr;
			log.debug("Creating new proxy connection to service {}@{} ...", servicePeerId, serviceAddress);
			return context.onContext(proxyClient.connect(serviceAddress));
		}).andThen(ar -> {
			pendingConnects--;
			if (ar.succeeded()) {
				if (!running) {
					ar.result().close();
					return;
				}
				long connectionId = nextConnectionId++;
				log.info("Created new proxy connection {} to service {}@{}", connectionId, servicePeerId, serviceAddress);
				ProxyConnection connection = new ProxyConnection(context, connectionId,
						peerContext, sessionContext, ar.result(), connectionHandler);
				connections.add(connection);	// starts idle until it relays
			} else {
				if (!running)
					return;
				connectFailures++;
				if (log.isDebugEnabled())
					log.error("Create new proxy connection to service {}@{} failed({})",
							servicePeerId, serviceAddress, connectFailures, ar.cause());
				else
					log.error("Create new proxy connection to service {}@{} failed({}): {}",
							servicePeerId, serviceAddress, connectFailures, ar.cause().getMessage());

				scheduleReconnect();
			}
		}).<Void>mapEmpty().recover(e -> context.succeededFuture());
	}

	private void scheduleReconnect() {
		if (!running || reconnectTimer != NO_TIMER)
			return;
		long reconnectDelay = Math.min(connectFailures * 5L, 60L) * 1000L;
		reconnectTimer = context.setTimer(reconnectDelay, unused -> {
			reconnectTimer = NO_TIMER;
			if (needsNewConnection())
				connect();
		});
	}

	private void connectionChallengeHandler(ProxyConnection connection, byte[] challenge) {
		byte[] deviceSig = deviceIdentity.sign(challenge);

		if (!connected) {
			clientSessionKeyPair = CryptoBox.KeyPair.random();
			connection.sendAuth(userId, deviceIdentity.getId(), clientSessionKeyPair.publicKey(),
					config.isNameAccessEnabled(), deviceSig, peerContext);
		} else {
			CryptoBox.KeyPair sessionKeyPair = requireInitialized(this.clientSessionKeyPair, "clientSessionKeyPair");
			connection.sendAttach(deviceIdentity.getId(), sessionKeyPair.publicKey(), deviceSig, peerContext);
		}
	}

	private CryptoContext authenticatedHandler(@SuppressWarnings("unused") ProxyConnection connection,
									  CryptoBox.PublicKey serverSessionPk, int maxConnections,
									  boolean nameAccess, String endpoint, @Nullable String namedEndpoint) {
		CryptoBox.KeyPair sessionKeyPair = requireInitialized(this.clientSessionKeyPair, "clientSessionKeyPair");

		this.maxConnections = maxConnections;
		this.nameAccessEnabled = nameAccess;
		this.endpoint = config.getUpstreamScheme() + "://" + endpoint;
		this.namedEndpoint = namedEndpoint == null ? null : NAMED_ENDPOINT_SCHEME + "://" + namedEndpoint;
		this.sessionContext = new CryptoContext(servicePeerId, serverSessionPk, sessionKeyPair.privateKey());
		this.connected = true;
		log.info("Proxy session {} authenticated, max connections: {}, endpoint: {}, named endpoint: {}",
				servicePeerId, maxConnections, endpoint, namedEndpoint != null ? namedEndpoint : "N/A");

		if (config.isAnnouncePeer()) {
			PeerInfo.Builder pb = PeerInfo.builder()
					.key(config.getDeviceKey());
			if (node != null)
				pb.node(node);
			if (namedEndpoint != null) {
				pb.endpoint(namedEndpoint);
				pb.extra(Map.of("altEndpoint", endpoint));
			} else {
				pb.endpoint(endpoint);
			}
			PeerInfo newPeerInfo = pb.build();
			// A reconnect can hand back a different endpoint; publish it immediately rather than
			// leaving the stale one in the DHT until the re-announce interval elapses.
			if (!Objects.equals(peerInfo, newPeerInfo))
				lastAnnounceTimestamp = 0;

			this.peerInfo = newPeerInfo;
			tryAnnouncePeer();
		}

		context.defer(() -> {
			ConnectionStatusListener listener = connectionStatusListener;
			if (listener != null)
				listener.connected();
		});

		return sessionContext;
	}

	private void connectionOpenHandler(@SuppressWarnings("unused") ProxyConnection connection) {
		connectFailures = 0;
		danglingTimestamp = 0;
		cancelReconnectTimer();
		cancelDanglingTimer();
	}

	private void connectionClosedHandler(ProxyConnection connection) {
		connections.remove(connection);	// keeps inFlight accurate even if torn down while relaying
		if (!running)
			return;

		if (connections.isEmpty()) {
			if (danglingTimestamp != 0)
				return;
			log.warn("Proxy session {} is dangling ...", servicePeerId);
			danglingTimestamp = MonotonicClock.elapsedMillis();
			cancelDanglingTimer();
			danglingTimer = context.setTimer(STOP_DELAY, unused -> {
				danglingTimer = NO_TIMER;
				if (running && danglingTimestamp > 0 && MonotonicClock.elapsedMillis() - danglingTimestamp >= STOP_DELAY) {
					log.info("Proxy session {} disconnected, reset session to reconnect", servicePeerId);
					boolean wasConnected = connected;
					reset();
					if (wasConnected) {
						ConnectionStatusListener listener = connectionStatusListener;
						if (listener != null)
							context.defer(listener::disconnected);
					}
					if (needsNewConnection())
						connect();
				}
			});
		} else if (needsNewConnection()) {
			connect();
		}
	}

	private void connectionIdleHandler(ProxyConnection connection) {
		if (connections.markIdle(connection) && connections.inFlight() == 0)
			idleTimestamp = MonotonicClock.elapsedMillis();
	}

	private void connectionBusyHandler(ProxyConnection connection) {
		connections.markBusy(connection);
		idleTimestamp = 0;
		if (needsNewConnection())
			connect();
	}

	private static <T> T requireInitialized(@Nullable T obj, String name) {
		return Objects.requireNonNull(obj, "INTERNAL ERROR: inconsistent state - " + name + " not initialized");
	}
}
