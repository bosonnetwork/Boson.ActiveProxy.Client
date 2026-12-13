/*
 * Copyright (c) 2026 -      bosonnetwork.io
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.net.ServerSocket;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import io.vertx.core.Context;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.internal.ContextInternal;
import io.vertx.core.net.NetServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.CryptoContext;
import io.bosonnetwork.Id;
import io.bosonnetwork.Node;
import io.bosonnetwork.PeerInfo;
import io.bosonnetwork.crypto.CryptoBox;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Random;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.json.Json;
import io.bosonnetwork.vertx.VertxContext;

public class ActiveProxyClientTest {
	private static final long TIMEOUT_SECONDS = 10;

	private Vertx vertx;

	@BeforeEach
	void setUp() {
		Json.initializeBosonJsonModule();
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		if (vertx != null) {
			vertx.close().toCompletionStage().toCompletableFuture().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
		}
	}

	@Test
	void testStartStopCallerContextAndDedicatedRootEventLoop() throws Exception {
		Signature.KeyPair serviceKey = Signature.KeyPair.random();
		CryptoIdentity serviceIdentity = new CryptoIdentity(serviceKey);
		AtomicInteger serverConnections = new AtomicInteger();

		NetServer server = startStubProxyServer(vertx, serviceIdentity, serverConnections,
				"198.51.100.10:10001", "proxy.example.test");

		try {
			Signature.KeyPair deviceKey = Signature.KeyPair.random();
			Configuration config = Configuration.builder()
					.service(serviceIdentity.getId(), "127.0.0.1", server.actualPort())
					.userId(Id.random())
					.deviceKey(deviceKey)
					.upstream("http://127.0.0.1:8080")
					.nameAccess(true)
					.build();

			ActiveProxyClient client = new ActiveProxyClient(vertx, null, config);

			CountDownLatch connectedLatch = new CountDownLatch(1);
			CountDownLatch disconnectedLatch = new CountDownLatch(1);
			AtomicReference<Context> connectedCtx = new AtomicReference<>();
			AtomicReference<Context> disconnectedCtx = new AtomicReference<>();

			client.addConnectionListener(new ConnectionStatusListener() {
				@Override
				public void connected() {
					connectedCtx.set(Vertx.currentContext());
					connectedLatch.countDown();
				}

				@Override
				public void disconnected() {
					disconnectedCtx.set(Vertx.currentContext());
					disconnectedLatch.countDown();
				}
			});

			VertxContext callerRoot = VertxContext.ofNew(vertx);
			ContextInternal duplicatedStartCtx = ((ContextInternal) callerRoot.context()).duplicate();
			CompletableFuture<Context> startCompletionCtx = new CompletableFuture<>();

			duplicatedStartCtx.runOnContext(v -> client.start().whenComplete((r, err) -> {
				if (err != null) {
					startCompletionCtx.completeExceptionally(err);
				} else {
					startCompletionCtx.complete(Vertx.currentContext());
				}
			}));

			assertSame(duplicatedStartCtx, startCompletionCtx.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
			assertTrue(connectedLatch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "client should authenticate and connect");
			assertTrue(client.isRunning());
			assertTrue(client.isConnected());
			assertTrue(client.isNameAccessEnabled());
			assertEquals("http://198.51.100.10:10001", client.getEndpoint());
			assertEquals(Optional.of("https://proxy.example.test"), client.getNamedEndpoint());

			Context sessionCtx = connectedCtx.get();
			assertNotNull(sessionCtx);
			assertTrue(sessionCtx.isEventLoopContext());
			assertFalse(((ContextInternal) sessionCtx).isDuplicate(),
					"session listener must run on a dedicated root event-loop context");
			assertNotSame(duplicatedStartCtx, sessionCtx);
			assertNotSame(callerRoot.context(), sessionCtx);

			CompletableFuture<Context> stopCompletionCtx = new CompletableFuture<>();
			callerRoot.run(() -> client.stop().whenComplete((r, err) -> {
				if (err != null) {
					stopCompletionCtx.completeExceptionally(err);
				} else {
					stopCompletionCtx.complete(Vertx.currentContext());
				}
			}));

			assertSame(callerRoot.context(), stopCompletionCtx.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
			assertTrue(disconnectedLatch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "stop should dispatch disconnected()");
			assertSame(sessionCtx, disconnectedCtx.get());
			assertFalse(client.isRunning());
			assertFalse(client.isConnected());
		} finally {
			server.close().toCompletionStage().toCompletableFuture().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			serviceIdentity.destroy();
		}
	}

	@Test
	void testStopCancelsPeriodicAndReconnectTimersIncludingIdZero() throws Exception {
		// Pick an unused closed TCP port so the initial connect attempt fails immediately and arms reconnectTimer.
		int closedPort;
		try (ServerSocket socket = new ServerSocket(0)) {
			closedPort = socket.getLocalPort();
		}

		// Use a fresh Vertx instance so periodicCheckTimer gets timer ID 0 and reconnectTimer gets timer ID 1.
		Vertx freshVertx = Vertx.vertx();
		try {
			Id servicePeerId = Id.of(Signature.KeyPair.random().publicKey().bytes());
			Configuration config = Configuration.builder()
					.service(servicePeerId, "127.0.0.1", closedPort)
					.userId(Id.random())
					.deviceKey(Signature.KeyPair.random())
					.upstream("http://127.0.0.1:8080")
					.build();

			ActiveProxyClient client = new ActiveProxyClient(freshVertx, null, config);
			client.start().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			assertTrue(client.isRunning());
			assertFalse(client.isConnected());

			client.stop().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			assertFalse(client.isRunning());

			assertFalse(freshVertx.cancelTimer(0L), "periodicCheckTimer (ID 0) should be cancelled on stop()");
			assertFalse(freshVertx.cancelTimer(1L), "reconnectTimer (ID 1) should be cancelled on stop()");
		} finally {
			freshVertx.close().toCompletionStage().toCompletableFuture().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
		}
	}

	@Test
	void testStopWhileFindPeerInFlightDoesNotLeakAndAllowsRestart() throws Exception {
		Signature.KeyPair serviceKey = Signature.KeyPair.random();
		CryptoIdentity serviceIdentity = new CryptoIdentity(serviceKey);
		AtomicInteger serverConnections = new AtomicInteger();

		NetServer server = startStubProxyServer(vertx, serviceIdentity, serverConnections,
				"198.51.100.20:10002", null);

		try {
			PeerInfo servicePeer = PeerInfo.builder()
					.key(serviceKey)
					.endpoint("tcp://127.0.0.1:" + server.actualPort())
					.build();

			CompletableFuture<Optional<PeerInfo>> firstLookup = new CompletableFuture<>();
			CountDownLatch firstLookupStarted = new CountDownLatch(1);
			CountDownLatch announceAttempted = new CountDownLatch(1);
			AtomicInteger lookupCalls = new AtomicInteger();

			Node stubNode = stubNode(vertx, id -> {
				if (lookupCalls.incrementAndGet() == 1) {
					firstLookupStarted.countDown();
					return firstLookup;
				}
				return CompletableFuture.completedFuture(Optional.of(servicePeer));
			}, peer -> {
				announceAttempted.countDown();
				return CompletableFuture.failedFuture(new RuntimeException("announce failed"));
			});

			Configuration config = Configuration.builder()
					.service(serviceIdentity.getId())
					.userId(Id.random())
					.deviceKey(Signature.KeyPair.random())
					.upstream("http://127.0.0.1:8080")
					.announcePeer(true)
					.build();

			ActiveProxyClient client = new ActiveProxyClient(vertx, stubNode, config);

			CompletableFuture<Void> firstStart = client.start();
			assertTrue(firstLookupStarted.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));

			// Stop while initial findPeer() is still pending.
			client.stop().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			assertFalse(client.isRunning());

			// Now complete the stale lookup from a plain thread: stopped session must not dial the server.
			firstLookup.complete(Optional.of(servicePeer));
			firstStart.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);

			CountDownLatch settled = new CountDownLatch(1);
			vertx.setTimer(150, id -> settled.countDown());
			assertTrue(settled.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
			assertEquals(0, serverConnections.get(), "stopped session must not connect after stale lookup completes");

			// Restarting the same ActiveProxyClient after stop() should connect cleanly.
			CountDownLatch connected = new CountDownLatch(1);
			client.addConnectionListener(new ConnectionStatusListener() {
				@Override
				public void connected() {
					connected.countDown();
				}

				@Override
				public void disconnected() {
				}
			});

			client.start().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			assertTrue(connected.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "restarted client should connect");
			assertTrue(announceAttempted.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "peer announce should run");
			assertEquals(1, serverConnections.get());
			assertEquals("http://198.51.100.20:10002", client.getEndpoint());

			client.stop().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			assertFalse(client.isRunning());
		} finally {
			server.close().toCompletionStage().toCompletableFuture().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
			serviceIdentity.destroy();
		}
	}

	private static NetServer startStubProxyServer(Vertx vertx, CryptoIdentity serviceIdentity,
			AtomicInteger connectionCounter, String endpoint, String namedEndpoint) throws Exception {
		NetServer server = vertx.createNetServer();
		server.connectHandler(socket -> {
			connectionCounter.incrementAndGet();
			byte[] challenge = new byte[32];
			Random.random().nextBytes(challenge);
			Buffer incoming = Buffer.buffer();

			socket.handler(chunk -> {
				incoming.appendBuffer(chunk);
				if (incoming.length() < Packet.HEADER_BYTES) {
					return;
				}
				int packetSize = incoming.getUnsignedShort(0);
				if (incoming.length() < packetSize) {
					return;
				}
				Buffer frame = incoming.slice(0, packetSize);
				try {
					Packet.Auth auth = Packet.Auth.decode(frame, serviceIdentity);
					if (!auth.verify(challenge)) {
						socket.close();
						return;
					}
					CryptoBox.KeyPair serverSessionKeyPair = CryptoBox.KeyPair.random();
					try (CryptoContext replyCtx = serviceIdentity.createCryptoContext(auth.deviceId())) {
						Packet.AuthAck ack = new Packet.AuthAck(
								serverSessionKeyPair.publicKey(), 4, namedEndpoint != null, endpoint, namedEndpoint);
						socket.write(ack.encode(replyCtx));
					} finally {
						serverSessionKeyPair.privateKey().destroy();
					}
				} catch (Exception e) {
					socket.close();
				}
			});

			socket.write(new Packet.Challenge(challenge).encode());
		});
		server.listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
		return server;
	}

	private static Node stubNode(Vertx vertx,
			Function<Id, CompletableFuture<Optional<PeerInfo>>> findPeerFn,
			Function<PeerInfo, CompletableFuture<Void>> announcePeerFn) {
		CryptoIdentity nodeIdentity = new CryptoIdentity();
		return (Node) Proxy.newProxyInstance(
				Node.class.getClassLoader(),
				new Class<?>[] { Node.class },
				(proxy, method, args) -> switch (method.getName()) {
					case "getId" -> nodeIdentity.getId();
					case "sign" -> nodeIdentity.sign((byte[]) args[0]);
					case "unwrap" -> {
						Class<?> clazz = (Class<?>) args[0];
						yield clazz.isInstance(vertx) ? Optional.of(clazz.cast(vertx)) : Optional.empty();
					}
					case "findPeer" -> findPeerFn.apply((Id) args[0]);
					case "announcePeer" -> announcePeerFn.apply((PeerInfo) args[0]);
					case "toString" -> "StubNode";
					default -> throw new UnsupportedOperationException("Unexpected Node call: " + method.getName());
				});
	}
}
