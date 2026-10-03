package hu.urvdvy.secure_password_manager.helpers;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
            assertEquals(value, HexUtil.toBigInteger(HexUtil.toHex(value)),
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

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void keepsTheWidthOfByteStringsSuchAsTheSalt() {
        BigInteger saltWithLeadingZeros = new BigInteger(1, new byte[] { 0x00, 0x00, 0x0a, (byte) 0xbc });

        assertEquals("00000abc", HexUtil.toHex(saltWithLeadingZeros, 8),
                "A salt is a byte string, so its leading zero bytes must survive the encoding.");
        assertEquals("ab".repeat(32), HexUtil.toHex(new BigInteger("ab".repeat(32), 16), 64),
                "A value that already has the width must stay as it is.");
        assertNull(HexUtil.toHex(null, 64), "A missing value encodes to no text at all.");
        assertThrows(IllegalArgumentException.class, () -> HexUtil.toHex(new BigInteger("abc", 16), 2),
                "A value wider than the requested width cannot be encoded without losing digits.");
    }

    @Test
    public void answersNullForTextThatIsNotHexadecimal() {
        assertNull(HexUtil.toBigInteger(null), "A missing field must not decode to a value.");
        assertNull(HexUtil.toBigInteger(""), "An empty field must not decode to a value.");
        assertNull(HexUtil.toBigInteger("not-hex"), "Letters outside the alphabet must not decode to a value.");
        assertNull(HexUtil.toBigInteger("12 34"), "Separators inside the text must not decode to a value.");
    }

    @Test
    public void acceptsTheFixedWidthTextTheRequestsRequire() {
        String padded = "00" + "ab".repeat(31);

        assertEquals(new BigInteger("ab".repeat(31), 16), HexUtil.toBigInteger(padded),
                "The request records demand a fixed width, so leading zeros must decode to the same value.");
    }
}
