package hu.urvdvy.secure_password_manager.controllers;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;

public class LogoutControllerTest extends ApiTestBase {

    private static final String LOGOUT_URL = "/api/v1/logout";

    private static final String LOGIN_REQUIRED = "Login is required.";

    private static boolean hasSessionCookie(ApiClient client) {
        return Arrays.stream(client.getCookies()).anyMatch(cookie -> cookie.getName().equals(SESSION_COOKIE_NAME));
    }

    @Test
    public void logsOutALoggedInClient() throws Exception {
        createAccount(EMAIL);
        ApiClient client = login(EMAIL);
        String sessionId = sessionIdOf(client);

        client.delete(LOGOUT_URL).andExpect(status().isNoContent());

        assertFalse(sessionExists(sessionId), "The session must be invalidated.");
        assertFalse(hasSessionCookie(client), "The session cookie must be cleared.");
    }

    @Test
    public void cancelsALoginWaitingOnTwoFactorAuthentication() throws Exception {
        enableTotp(createAccount(EMAIL));
        ApiClient client = loginPending(EMAIL);
        String sessionId = sessionIdOf(client);

        client.delete(LOGOUT_URL).andExpect(status().isNoContent());

        assertFalse(sessionExists(sessionId), "The pending login must be invalidated.");
    }

    @Test
    public void doesNotAffectTheOtherSessionsOfTheAccount() throws Exception {
        createAccount(EMAIL);
        ApiClient client = login(EMAIL);
        ApiClient otherClient = login(EMAIL);
        String otherSessionId = sessionIdOf(otherClient);

        client.delete(LOGOUT_URL).andExpect(status().isNoContent());

        assertTrue(sessionExists(otherSessionId), "Other sessions must stay valid.");
        SecurityContext context = sessionAttributeOf(otherClient,
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertInstanceOf(PreAuthenticatedAuthenticationToken.class, context.getAuthentication());
    }

    @Test
    public void anonymousClientsCannotLogOut() throws Exception {
        ApiClient client = clientWithSession();
        String sessionId = sessionIdOf(client);

        client.delete(LOGOUT_URL)
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));

        assertTrue(sessionExists(sessionId), "A rejected request must not touch the session.");
    }
}
