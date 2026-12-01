package com.example.demo.filter;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TrustedProxyAddressResolverTest {

    @Test
    void ignoresForwardedHeaderWhenDirectPeerIsNotTrusted() throws Exception {
        TrustedProxyAddressResolver resolver = new TrustedProxyAddressResolver("10.0.0.0/8");

        assertEquals("198.51.100.20",
                resolver.resolve(InetAddress.getByName("198.51.100.20"), "203.0.113.99"));
    }

    @Test
    void usesClientAddressOnlyWhenDirectPeerIsTrusted() throws Exception {
        TrustedProxyAddressResolver resolver = new TrustedProxyAddressResolver("10.0.0.0/8");

        assertEquals("203.0.113.15",
                resolver.resolve(InetAddress.getByName("10.2.3.4"), "203.0.113.15"));
    }

    @Test
    void walksForwardedChainFromNearestProxyTowardClient() throws Exception {
        TrustedProxyAddressResolver resolver =
                new TrustedProxyAddressResolver("10.0.0.0/8,192.0.2.0/24");

        assertEquals("203.0.113.15",
                resolver.resolve(InetAddress.getByName("10.0.0.10"),
                        "203.0.113.15, 192.0.2.10"));
    }

    @Test
    void malformedForwardedChainFallsBackToDirectTrustedPeer() throws Exception {
        TrustedProxyAddressResolver resolver = new TrustedProxyAddressResolver("10.0.0.0/8");

        assertEquals("10.2.3.4",
                resolver.resolve(InetAddress.getByName("10.2.3.4"), "attacker.example"));
    }

    @Test
    void rejectsInvalidTrustedProxyCidrAtStartup() {
        assertThrows(IllegalArgumentException.class,
                () -> new TrustedProxyAddressResolver("not-a-cidr"));
    }

    @Test
    void honorsIpv6TrustedProxyRanges() throws Exception {
        TrustedProxyAddressResolver resolver =
                new TrustedProxyAddressResolver("2001:db8:abcd::/48");

        assertEquals("203.0.113.8",
                resolver.resolve(InetAddress.getByName("2001:db8:abcd::10"), "203.0.113.8"));
    }
}
