package hu.urvdvy.secure_password_manager.helpers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;

public class HexUtilTest {

    @Test
    public void roundTripsTheValuesOfTheExchange() {
        BigInteger[] values = {
                BigInteger.ZERO,
                BigInteger.ONE,
                BigInteger.valueOf(2),
                new BigInteger("deadbeef", 16),
                new BigInteger(1, new byte[] { 0x00, 0x7f, (byte) 0xff }),
                new SrpConfig().srp6GroupParameters().getN()
        };

        for (BigInteger value : values) {
            assertEquals(value, HexUtil.fromHex(HexUtil.toHex(value)),
                    "A value the server sends has to decode back to itself, " + value + " did not.");
        }
    }

    @Test
    public void keepsTheUnpaddedEncodingTheEndpointsAlreadyAnswerWith() {
        assertEquals("0", HexUtil.toHex(BigInteger.ZERO),
                "The endpoints published hexadecimal without leading zeros, so zero is a single digit.");
        assertEquals("2", HexUtil.toHex(BigInteger.TWO),
                "A small value must not be widened to the length of the modulus.");
        assertNull(HexUtil.toHex(null), "A missing value encodes to no text at all.");
    }

    @Test
    public void answersNullForTextThatIsNotHexadecimal() {
        assertNull(HexUtil.fromHex(null), "A missing field must not decode to a value.");
        assertNull(HexUtil.fromHex(""), "An empty field must not decode to a value.");
        assertNull(HexUtil.fromHex("not-hex"), "Letters outside the alphabet must not decode to a value.");
        assertNull(HexUtil.fromHex("12 34"), "Separators inside the text must not decode to a value.");
    }

    @Test
    public void acceptsTheFixedWidthTextTheRequestsRequire() {
        String padded = "00" + "ab".repeat(31);

        assertEquals(new BigInteger("ab".repeat(31), 16), HexUtil.fromHex(padded),
                "The request records demand a fixed width, so leading zeros must decode to the same value.");
    }
}
