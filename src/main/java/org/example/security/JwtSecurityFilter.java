package org.example.security;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import org.example.service.AuthService;
import org.example.entity.User;

import java.util.Optional;

@Provider
@Priority(Priorities.AUTHENTICATION)
public class JwtSecurityFilter implements ContainerRequestFilter {

    @Inject
    AuthService authService;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        String path = requestContext.getUriInfo().getPath();
        
        // Auth endpoint'lerini ve public endpoint'leri atla
        if (path.startsWith("auth/login") || path.startsWith("auth/logout") || 
            path.equals("auth/me") || path.startsWith("q/")) {
            return;
        }

        // Cookie'den token'ı al
        Cookie authCookie = requestContext.getCookies().get("auth_token");
        if (authCookie == null) {
            requestContext.abortWith(Response.status(Response.Status.UNAUTHORIZED)
                    .entity("{\"error\":\"Authentication required\"}")
                    .build());
            return;
        }

        String token = authCookie.getValue();
        Optional<User> userOpt = authService.validateTokenAndGetUser(token);
        
        if (userOpt.isEmpty()) {
            requestContext.abortWith(Response.status(Response.Status.UNAUTHORIZED)
                    .entity("{\"error\":\"Invalid token\"}")
                    .build());
            return;
        }

        // Kullanıcı bilgilerini request context'e ekle
        User user = userOpt.get();
        requestContext.setProperty("user", user);
        requestContext.setProperty("userId", user.id);
        requestContext.setProperty("userRole", user.role != null ? user.role.role_title : "USER");
    }
}
