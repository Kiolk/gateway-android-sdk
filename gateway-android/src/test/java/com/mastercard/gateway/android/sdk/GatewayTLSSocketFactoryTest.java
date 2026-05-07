package com.mastercard.gateway.android.sdk;

import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class GatewayTLSSocketFactoryTest {

    private SSLSocketFactory mockInternalFactory;
    private SSLSocket mockSslSocket;
    private GatewayTLSSocketFactory factory;

    @Before
    public void setUp() {
        mockInternalFactory = mock(SSLSocketFactory.class);
        mockSslSocket = mock(SSLSocket.class);

        SSLContext mockSslContext = mock(SSLContext.class);
        when(mockSslContext.getSocketFactory()).thenReturn(mockInternalFactory);

        factory = new GatewayTLSSocketFactory(mockSslContext);
    }

    // --- enableTLSOnSocket: protocol filtering ---

    @Test
    public void enablesTls12Only_whenOnlyTls12IsSupported() throws IOException {
        // API 21–28: TLSv1.2 present, TLSv1.3 not yet available
        withSupportedProtocols("TLSv1", "TLSv1.1", "TLSv1.2");
        when(mockInternalFactory.createSocket()).thenReturn(mockSslSocket);

        factory.createSocket();

        assertArrayEquals(new String[]{"TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void enablesTls13BeforeTls12_whenBothAreSupported() throws IOException {
        // API 29–35: both TLSv1.2 and TLSv1.3 available — TLSv1.3 should be preferred
        withSupportedProtocols("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3");
        when(mockInternalFactory.createSocket()).thenReturn(mockSslSocket);

        factory.createSocket();

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void enablesTls13AndTls12_whenTls11IsAbsent_simulatesAndroid16() throws IOException {
        // Android 16 (API 36) removed TLSv1.1 from Conscrypt. The original hardcoded
        // ["TLSv1.1", "TLSv1.2"] array would throw IllegalArgumentException here.
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        when(mockInternalFactory.createSocket()).thenReturn(mockSslSocket);

        factory.createSocket();

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void doesNotSetProtocols_whenSocketIsNotSSLSocket() throws IOException {
        // Plain (non-TLS) socket: setEnabledProtocols must not be called
        Socket plainSocket = mock(Socket.class);
        when(mockInternalFactory.createSocket()).thenReturn(plainSocket);

        Socket result = factory.createSocket();

        assertSame(plainSocket, result);
        verify(plainSocket, never()).toString(); // sanity: no unexpected interactions
    }

    // --- createSocket overloads: verify each delegates and applies TLS filtering ---

    @Test
    public void appliesTlsFiltering_whenCreateSocketWithHostAndPort() throws IOException {
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        when(mockInternalFactory.createSocket(anyString(), anyInt())).thenReturn(mockSslSocket);

        factory.createSocket("example.com", 443);

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void appliesTlsFiltering_whenCreateSocketWithHostPortAndLocalAddress() throws IOException {
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        when(mockInternalFactory.createSocket(anyString(), anyInt(), any(InetAddress.class), anyInt()))
                .thenReturn(mockSslSocket);

        factory.createSocket("example.com", 443, InetAddress.getLoopbackAddress(), 0);

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void appliesTlsFiltering_whenCreateSocketWithExistingSocket() throws IOException {
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        Socket existingSocket = mock(Socket.class);
        when(mockInternalFactory.createSocket(any(Socket.class), anyString(), anyInt(), anyBoolean()))
                .thenReturn(mockSslSocket);

        factory.createSocket(existingSocket, "example.com", 443, true);

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void appliesTlsFiltering_whenCreateSocketWithInetAddress() throws IOException {
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        InetAddress address = InetAddress.getLoopbackAddress();
        when(mockInternalFactory.createSocket(any(InetAddress.class), anyInt()))
                .thenReturn(mockSslSocket);

        factory.createSocket(address, 443);

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    @Test
    public void appliesTlsFiltering_whenCreateSocketWithInetAddressAndLocalAddress() throws IOException {
        withSupportedProtocols("TLSv1.2", "TLSv1.3");
        InetAddress address = InetAddress.getLoopbackAddress();
        when(mockInternalFactory.createSocket(any(InetAddress.class), anyInt(), any(InetAddress.class), anyInt()))
                .thenReturn(mockSslSocket);

        factory.createSocket(address, 443, InetAddress.getLoopbackAddress(), 0);

        assertArrayEquals(new String[]{"TLSv1.3", "TLSv1.2"}, captureEnabledProtocols());
    }

    // --- helpers ---

    private void withSupportedProtocols(String... protocols) {
        when(mockSslSocket.getSupportedProtocols()).thenReturn(protocols);
    }

    @SuppressWarnings("unchecked")
    private String[] captureEnabledProtocols() {
        ArgumentCaptor<String[]> captor = ArgumentCaptor.forClass(String[].class);
        verify(mockSslSocket).setEnabledProtocols(captor.capture());
        return captor.getValue();
    }
}
