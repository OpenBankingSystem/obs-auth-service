package ua.obs.auth.network;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpResolverTest {
    private final ClientIpResolver resolver = new ClientIpResolver(
            new NetworkProperties(List.of("10.0.0.0/8", "2001:db8:1::/48")));

    @Test
    void ignoresSpoofedHeadersFromAnUntrustedSocketPeer() {
        MockHttpServletRequest request = request("198.51.100.8", "192.0.2.1");
        request.addHeader("Forwarded", "for=192.0.2.1");
        request.addHeader("X-Real-IP", "192.0.2.1");
        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.8");
    }

    @Test
    void ignoresEvenMalformedForwardingHeadersFromAnUntrustedSocketPeer() {
        assertThat(resolver.resolve(request("192.0.2.1", "not-an-address"))).isEqualTo("192.0.2.1");
    }

    @Test
    void walksTrustedHopsFromTheRightAndDisregardsAnAttackerControlledPrefix() {
        MockHttpServletRequest request = request("10.0.0.3",
                "192.0.2.1, 198.51.100.8, 10.0.0.1, 10.0.0.2");
        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.8");
    }

    @Test
    void retainsOrderAcrossMultipleHeaderLines() {
        MockHttpServletRequest request = request("10.0.0.3", "192.0.2.1, 198.51.100.8");
        request.addHeader("X-Forwarded-For", "10.0.0.1, 10.0.0.2");
        assertThat(resolver.resolve(request)).isEqualTo("198.51.100.8");
    }

    @Test
    void supportsMixedIpv4Ipv6ProxyHopsAndCanonicalizesTheClient() {
        MockHttpServletRequest request = request("2001:db8:1::3",
                "2001:0DB8:0002:0000:0000:0000:0000:0001, 10.0.0.2");
        assertThat(resolver.resolve(request)).isEqualTo("2001:db8:2::1");
    }

    @Test
    void permitsATrustedNetworkClientAtTheStartOfTheChain() {
        assertThat(resolver.resolve(request("10.0.0.3", "10.0.0.1, 10.0.0.2")))
                .isEqualTo("10.0.0.1");
    }

    @Test
    void refusesMissingForwardedHeaderFromATrustedProxy() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("10.0.0.1");
        request.addHeader("Forwarded", "for=192.0.2.1");
        assertThatThrownBy(() -> resolver.resolve(request)).isInstanceOf(InvalidClientIpException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "192.0.2.1,", ",192.0.2.1", "unknown", "localhost",
            "192.0.2.1:443", "[2001:db8::1]", "fe80::1%eth0", "192.0.2.1, bad, 10.0.0.2"})
    void refusesMalformedForwardedChainsRatherThanFallingBackToProxyIp(String chain) {
        assertThatThrownBy(() -> resolver.resolve(request("10.0.0.1", chain)))
                .isInstanceOf(InvalidClientIpException.class);
    }

    @Test
    void refusesOverlongHeaderAndTooManyHops() {
        assertThatThrownBy(() -> resolver.resolve(request("10.0.0.1", " ".repeat(8_193))))
                .isInstanceOf(InvalidClientIpException.class);
        String chain = String.join(",", java.util.Collections.nCopies(33, "10.0.0.1"));
        assertThatThrownBy(() -> resolver.resolve(request("10.0.0.1", chain)))
                .isInstanceOf(InvalidClientIpException.class);
    }

    @Test
    void treatsAnIpv4MappedAddressAsTheIpv4Client() {
        assertThat(resolver.resolve(request("::ffff:10.0.0.3", "::ffff:198.51.100.8"))).isEqualTo("198.51.100.8");
    }

    @Test
    void limitsCountAnIpv6NetworkAsOneCustomerAndIpv4AddressesSeparately() {
        assertThat(ClientIpResolver.rateSubject("2001:db8:2:3::1")).isEqualTo(ClientIpResolver.rateSubject("2001:db8:2:3:ffff::9"))
                .isNotEqualTo(ClientIpResolver.rateSubject("2001:db8:2:4::1"));
        assertThat(ClientIpResolver.rateSubject("198.51.100.8")).isEqualTo("198.51.100.8");
    }

    @Test
    void refusesInvalidProxyConfiguration() {
        assertThatThrownBy(() -> new ClientIpResolver(new NetworkProperties(List.of("gateway.internal"))))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsANonNumericSocketPeer() {
        assertThatThrownBy(() -> resolver.resolve(request("localhost", "192.0.2.1")))
                .isInstanceOf(InvalidClientIpException.class);
    }

    private static MockHttpServletRequest request(String remote, String header) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(remote);
        request.addHeader("X-Forwarded-For", header);
        return request;
    }
}
