package org.example.resource;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import org.example.entity.User;
import org.example.service.AuthService;

import jakarta.inject.Inject;
import java.net.URI;
import java.util.Optional;

@Path("/auth")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class AuthResource {

    @Inject
    AuthService authService;

    @Context
    UriInfo uriInfo;

    @POST
    @Path("/login")
    public Response login(Credentials credentials, @Context HttpHeaders headers) {
        Optional<User> userOpt = authService.login(credentials.email, credentials.password);
        if (userOpt.isPresent()) {
            User user = userOpt.get();
            String token = authService.generateTokenForUser(user);
            
            // Güvenli cookie oluştur
            NewCookie authCookie = new NewCookie.Builder("auth_token")
                    .value(token)
                    .path("/")
                    .maxAge(3600) // 1 saat
                    .httpOnly(true)
                    .secure(true) // HTTPS için
                    .sameSite(NewCookie.SameSite.STRICT)
                    .build();

            // Kullanıcı bilgilerini döndür (parola hariç)
            UserResponse userResponse = new UserResponse();
            userResponse.id = user.id;
            userResponse.email = user.email;
            userResponse.name = user.name;
            userResponse.surname = user.surname;
            userResponse.role = user.role != null ? user.role.role_title : "USER";

            return Response.ok(userResponse)
                    .cookie(authCookie)
                    .build();
        } else {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(new ErrorResponse("Geçersiz email veya parola"))
                    .build();
        }
    }

    @POST
    @Path("/logout")
    public Response logout() {
        // Cookie'yi sil
        NewCookie authCookie = new NewCookie.Builder("auth_token")
                .value("")
                .path("/")
                .maxAge(0)
                .httpOnly(true)
                .secure(true)
                .sameSite(NewCookie.SameSite.STRICT)
                .build();

        return Response.ok(new SuccessResponse("Başarıyla çıkış yapıldı"))
                .cookie(authCookie)
                .build();
    }

    @GET
    @Path("/me")
    public Response getCurrentUser(@CookieParam("auth_token") String token) {
        if (token == null) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(new ErrorResponse("Token bulunamadı"))
                    .build();
        }

        Optional<User> userOpt = authService.validateTokenAndGetUser(token);
        if (userOpt.isPresent()) {
            User user = userOpt.get();
            UserResponse userResponse = new UserResponse();
            userResponse.id = user.id;
            userResponse.email = user.email;
            userResponse.name = user.name;
            userResponse.surname = user.surname;
            userResponse.role = user.role != null ? user.role.role_title : "USER";

            return Response.ok(userResponse).build();
        } else {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(new ErrorResponse("Geçersiz token"))
                    .build();
        }
    }

    public static class Credentials {
        public String email;
        public String password;
    }

    public static class UserResponse {
        public Long id;
        public String email;
        public String name;
        public String surname;
        public String role;
    }

    public static class ErrorResponse {
        public String error;
        
        public ErrorResponse(String error) {
            this.error = error;
        }
    }

    public static class SuccessResponse {
        public String message;
        
        public SuccessResponse(String message) {
            this.message = message;
        }
    }
}
