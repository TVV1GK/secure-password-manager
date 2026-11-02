package hu.urvdvy.secure_password_manager.helpers;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

public class HexUtilTest {

    @Nested
    public class ToHex {

        @Test
        public void encodesHexadecimal() {
            assertEquals("0", HexUtil.toHex(BigInteger.ZERO));
            assertEquals("abcdef", HexUtil.toHex(new BigInteger("abcDEF", 16)));
            assertEquals("-abcdef", HexUtil.toHex(new BigInteger("-abcdef", 16)));
        }

        @Test
        public void encodesNullAsNull() {
            assertNull(HexUtil.toHex(null));
        }
    }

    @Nested
    public class ToHexWithWidth {

        @Test
        public void padsToTheWidthWithLeadingZeros() {
            assertEquals("0000abcdef", HexUtil.toHex(new BigInteger("abcdef", 16), 10));
            assertEquals("0000000000", HexUtil.toHex(BigInteger.ZERO, 10));
        }

        @Test
        public void keepsAValueThatAlreadyHasTheWidth() {
            assertEquals("abcdef", HexUtil.toHex(new BigInteger("abcDEF", 16), 6));
        }

        @Test
        public void rejectsAValueWiderThanTheWidth() {
            assertThrows(IllegalArgumentException.class, () -> HexUtil.toHex(new BigInteger("abcdef", 16), 3));
        }

        @Test
        public void encodesNullAndNegativeValuesAsNull() {
            assertNull(HexUtil.toHex(null, 10));
            assertNull(HexUtil.toHex(new BigInteger("-abcdef", 16), 10));
        }
    }

    @Nested
    public class ToBigInteger {

        @Test
        public void decodesHexadecimal() {
            assertEquals(new BigInteger("11259375"), HexUtil.toBigInteger("abcDEF"));
            assertEquals(new BigInteger("-11259375"), HexUtil.toBigInteger("-abcdef"));
        }

        @Test
        public void ignoresLeadingZeros() {
            assertEquals(new BigInteger("11259375"), HexUtil.toBigInteger("0000abcdef"));
        }

        @Test
        public void decodesNullAsNull() {
            assertNull(HexUtil.toBigInteger(null));
        }

        @ParameterizedTest
        @ValueSource(strings = { "", "xyz", "abc def", "abc-def" })
        public void decodesInvalidHexadecimalAsNull(String hex) {
            assertNull(HexUtil.toBigInteger(hex));
        }
    }
}
