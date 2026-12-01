package com.example.demo.filter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Resolves the originating client address without trusting caller-supplied
 * forwarding headers. X-Forwarded-For is considered only when the direct
 * network peer belongs to an explicitly configured trusted proxy CIDR.
 */
@Component
public class TrustedProxyAddressResolver {
    private static final int MAX_FORWARDED_HEADER_LENGTH = 1024;
    private static final int MAX_FORWARDED_HOPS = 16;

    private final List<Cidr> trustedProxyCidrs;

    public TrustedProxyAddressResolver(
            @Value("${app.edge-rate-limit.trusted-proxy-cidrs:}") String trustedProxyCidrs) {
        this.trustedProxyCidrs = parseCidrs(trustedProxyCidrs);
    }

    public String resolve(ServerWebExchange exchange) {
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        if (remote == null || remote.getAddress() == null) {
            return "unknown";
        }
        return resolve(remote.getAddress(),
                exchange.getRequest().getHeaders().getFirst("X-Forwarded-For"));
    }

    String resolve(InetAddress directPeer, String forwardedFor) {
        if (directPeer == null) {
            return "unknown";
        }
        String directAddress = directPeer.getHostAddress();
        if (!isTrusted(directPeer)) {
            return directAddress;
        }
        if (forwardedFor == null || forwardedFor.isBlank()
                || forwardedFor.length() > MAX_FORWARDED_HEADER_LENGTH) {
            return directAddress;
        }

        String[] hops = forwardedFor.split(",", -1);
        if (hops.length == 0 || hops.length > MAX_FORWARDED_HOPS) {
            return directAddress;
        }

        InetAddress current = directPeer;
        for (int index = hops.length - 1; index >= 0; index--) {
            // Stop at the first untrusted hop when walking from the trusted
            // network edge toward the original client.
            if (!isTrusted(current)) {
                return current.getHostAddress();
            }
            InetAddress parsedHop = parseIpLiteral(hops[index].trim());
            if (parsedHop == null) {
                // Malformed forwarded chains are never used for rate-limit keys.
                return directAddress;
            }
            current = parsedHop;
        }
        return current.getHostAddress();
    }

    private boolean isTrusted(InetAddress address) {
        return trustedProxyCidrs.stream().anyMatch(cidr -> cidr.contains(address));
    }

    private static List<Cidr> parseCidrs(String configured) {
        if (configured == null || configured.isBlank()) {
            return List.of();
        }

        List<Cidr> result = new ArrayList<>();
        for (String value : configured.split(",")) {
            String item = value.trim();
            if (!item.isEmpty()) {
                result.add(Cidr.parse(item));
            }
        }
        return List.copyOf(result);
    }

    private static InetAddress parseIpLiteral(String value) {
        if (value == null || value.isBlank() || value.indexOf('%') >= 0
                || value.indexOf('/') >= 0 || value.indexOf('[') >= 0 || value.indexOf(']') >= 0) {
            return null;
        }

        try {
            if (value.indexOf(':') >= 0) {
                if (!value.matches("[0-9a-fA-F:.]+")) {
                    return null;
                }
                InetAddress parsed = InetAddress.getByName(value);
                return parsed.getAddress().length == 16 ? parsed : null;
            }

            if (!value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
                return null;
            }
            String[] octets = value.split("\\.");
            byte[] address = new byte[4];
            for (int index = 0; index < octets.length; index++) {
                int octet = Integer.parseInt(octets[index]);
                if (octet > 255) {
                    return null;
                }
                address[index] = (byte) octet;
            }
            return InetAddress.getByAddress(address);
        } catch (UnknownHostException | NumberFormatException exception) {
            return null;
        }
    }

    private record Cidr(byte[] network, int prefixLength) {
        static Cidr parse(String value) {
            String[] parts = value.split("/", -1);
            if (parts.length > 2) {
                throw new IllegalArgumentException("Invalid trusted proxy CIDR: " + value);
            }
            InetAddress address = parseIpLiteral(parts[0].trim());
            if (address == null) {
                throw new IllegalArgumentException("Trusted proxy CIDR must contain a numeric IP literal: " + value);
            }
            int maximum = address.getAddress().length * 8;
            int prefix = parts.length == 2 ? Integer.parseInt(parts[1]) : maximum;
            if (prefix < 0 || prefix > maximum) {
                throw new IllegalArgumentException("Invalid trusted proxy CIDR prefix: " + value);
            }
            return new Cidr(address.getAddress(), prefix);
        }

        boolean contains(InetAddress address) {
            byte[] candidate = address.getAddress();
            if (candidate.length != network.length) {
                return false;
            }
            int completeBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int index = 0; index < completeBytes; index++) {
                if (candidate[index] != network[index]) {
                    return false;
                }
            }
            if (remainingBits == 0) {
                return true;
            }
            int mask = 0xFF << (8 - remainingBits);
            return (candidate[completeBytes] & mask) == (network[completeBytes] & mask);
        }
    }
}
