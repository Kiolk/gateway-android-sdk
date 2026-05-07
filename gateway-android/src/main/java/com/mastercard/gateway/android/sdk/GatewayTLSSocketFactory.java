package com.mastercard.gateway.android.sdk;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Custom SSL socket factory required to enable TLSv1.2 on KitKat devices and below
 */
class GatewayTLSSocketFactory extends SSLSocketFactory {

    private SSLSocketFactory internalSSLSocketFactory;

    public GatewayTLSSocketFactory(SSLContext context) {
        internalSSLSocketFactory = context.getSocketFactory();
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return internalSSLSocketFactory.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return internalSSLSocketFactory.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket());
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket(s, host, port, autoClose));
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException, UnknownHostException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException, UnknownHostException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket(host, port));
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
        return enableTLSOnSocket(internalSSLSocketFactory.createSocket(address, port, localAddress, localPort));
    }

    private Socket enableTLSOnSocket(Socket socket) {
        if (socket instanceof SSLSocket) {
            SSLSocket sslSocket = (SSLSocket) socket;

            // Build the enabled-protocol list by intersecting our preferred order with what the
            // OS actually supports at runtime. setEnabledProtocols() throws IllegalArgumentException
            // if any entry is unsupported (e.g. TLSv1.1 was removed in Android 16 / API 36), so
            // we never pass a hardcoded list directly.
            //
            // To support additional protocols (e.g. TLSv1.1 for minSdk < 21), add them here.
            // The filter ensures they are only enabled when the OS provides them.
            List<String> preferred = Arrays.asList("TLSv1.3", "TLSv1.2");
            List<String> supported = Arrays.asList(sslSocket.getSupportedProtocols());
            List<String> toEnable = new ArrayList<>();
            for (String protocol : preferred) {
                if (supported.contains(protocol)) {
                    toEnable.add(protocol);
                }
            }
            if (!toEnable.isEmpty()) {
                sslSocket.setEnabledProtocols(toEnable.toArray(new String[0]));
            }
        }
        return socket;
    }
}
