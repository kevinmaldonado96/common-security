package org.example.security.filter;

import io.jsonwebtoken.Claims;
import org.example.security.utils.JwtTokenUtils;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;

public class JwtWebfluxValidationFilter implements WebFilter {

    private final JwtTokenUtils jwtTokenUtils;

    public JwtWebfluxValidationFilter(JwtTokenUtils jwtTokenUtils) {
        this.jwtTokenUtils = jwtTokenUtils;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {

        String header = exchange.getRequest()
                .getHeaders()
                .getFirst(JwtTokenUtils.HEADER_AUTHORIZATION);

        if (header == null || !header.startsWith(JwtTokenUtils.PREFIX_TOKEN)) {
            return chain.filter(exchange);
        }

        String token = header.substring(7);

        try {
            Claims claims = jwtTokenUtils.getTokenPayload(token);
            String username = claims.getSubject();

            List<String> roles = claims.get("roles", List.class);

            List<SimpleGrantedAuthority> authorities = roles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .toList();

            Authentication auth = new UsernamePasswordAuthenticationToken(
                    username,
                    token,
                    authorities
            );

            return chain.filter(exchange)
                    .contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));

        } catch (Exception e) {
            exchange.getResponse().setStatusCode(org.springframework.http.HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }
    }
}
