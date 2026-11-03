package hu.urvdvy.secure_password_manager.testsupport;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import jakarta.servlet.http.Cookie;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public class ApiClient {

    private final MockMvc mockMvc;
    private final ObjectMapper objectMapper;
    private final Map<String, Cookie> cookies = new LinkedHashMap<>();

    public ApiClient(MockMvc mockMvc, ObjectMapper objectMapper) {
        this.mockMvc = mockMvc;
        this.objectMapper = objectMapper;
    }

    public ResultActions perform(MockHttpServletRequestBuilder request) throws Exception {
        if (!cookies.isEmpty()) {
            request.cookie(cookies.values().toArray(Cookie[]::new));
        }

        ResultActions result = mockMvc.perform(request);
        storeCookies(result.andReturn().getResponse().getCookies());

        return result;
    }

    public Cookie[] getCookies() {
        return cookies.values().toArray(Cookie[]::new);
    }

    public void storeCookies(Cookie... responseCookies) {
        for (Cookie cookie : responseCookies) {
            if (cookie.getMaxAge() == 0) {
                cookies.remove(cookie.getName());
            } else {
                cookies.put(cookie.getName(), cookie);
            }
        }
    }

    public ResultActions get(String url, Object... uriVariables) throws Exception {
        return perform(MockMvcRequestBuilders.get(url, uriVariables));
    }

    public ResultActions post(String url) throws Exception {
        return perform(MockMvcRequestBuilders.post(url));
    }

    public ResultActions post(String url, Object body) throws Exception {
        return perform(withJson(MockMvcRequestBuilders.post(url), body));
    }

    public ResultActions postWithToken(String url, String verificationToken, Object body) throws Exception {
        return perform(withJson(MockMvcRequestBuilders.post(url), body)
                .header(EmailVerificationService.TOKEN_HEADER, verificationToken));
    }

    public ResultActions put(String url, Object body) throws Exception {
        return perform(withJson(MockMvcRequestBuilders.put(url), body));
    }

    public ResultActions patch(String url) throws Exception {
        return perform(MockMvcRequestBuilders.patch(url));
    }

    public ResultActions delete(String url) throws Exception {
        return perform(MockMvcRequestBuilders.delete(url));
    }

    public ResultActions delete(String url, Object body) throws Exception {
        return perform(withJson(MockMvcRequestBuilders.delete(url), body));
    }

    public JsonNode json(ResultActions result) throws Exception {
        return objectMapper.readTree(result.andReturn().getResponse().getContentAsString());
    }

    private MockHttpServletRequestBuilder withJson(MockHttpServletRequestBuilder request, Object body) {
        return request.contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(body));
    }
}
