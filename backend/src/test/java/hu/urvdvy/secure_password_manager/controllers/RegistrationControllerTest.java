package hu.urvdvy.secure_password_manager.controllers;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import tools.jackson.databind.JsonNode;

public class RegistrationControllerTest extends ApiTestBase {

    private static final String MODULUS_URL = "/api/v1/auth/register/modulus";

    private static String literalDataOf(String armored) throws Exception {
        try (InputStream in = PGPUtil.getDecoderStream(
                new ByteArrayInputStream(armored.getBytes(StandardCharsets.UTF_8)))) {
            JcaPGPObjectFactory factory = new JcaPGPObjectFactory(in);
            Object object = factory.nextObject();
            while (object != null) {
                if (object instanceof PGPCompressedData compressed) {
                    factory = new JcaPGPObjectFactory(compressed.getDataStream());
                } else if (object instanceof PGPLiteralData literal) {
                    return new String(literal.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                }
                object = factory.nextObject();
            }
        }
        throw new AssertionError("The signed message does not contain literal data.");
    }

    @Nested
    public class Modulus {

        @Test
        public void clientsReceiveTheSignedGroupParameters() throws Exception {
            String armored = client().get(MODULUS_URL)
                    .andExpect(status().isOk())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_PLAIN))
                    .andExpect(content().string(containsString("-----BEGIN PGP MESSAGE-----")))
                    .andReturn().getResponse().getContentAsString();

            JsonNode modulus = objectMapper.readTree(literalDataOf(armored));
            SRP6GroupParameters group = new SrpConfig().srp6GroupParameters();
            assertEquals(HexUtil.toHex(group.getN()), modulus.get("modulus").asString());
            assertEquals(HexUtil.toHex(group.getG()), modulus.get("generator").asString());
            assertEquals(SrpConfig.HASH_ALGORITHM, modulus.get("hashAlgorithm").asString());
            assertEquals(group.getN().bitLength(), modulus.get("bits").asInt());
            assertEquals(SrpConfig.GROUP_HEX_LENGTH, modulus.get("groupHexLength").asInt());
            assertEquals(SrpConfig.SALT_HEX_LENGTH, modulus.get("saltHexLength").asInt());
            assertEquals(SrpConfig.EVIDENCE_HEX_LENGTH, modulus.get("evidenceHexLength").asInt());
        }
    }
}
