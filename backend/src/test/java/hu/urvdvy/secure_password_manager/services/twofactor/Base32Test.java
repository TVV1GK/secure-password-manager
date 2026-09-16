package hu.urvdvy.secure_password_manager.services.twofactor;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.services.twofactor.totp.Base32Preprocessor;

public class Base32Test {

    @Test
    public void encodesTheRfc4648TestVectors() {
        assertEquals("", Base32Preprocessor.encode("".getBytes(US_ASCII)),
                "An empty input must encode to an empty string.");
        assertEquals("MY======", Base32Preprocessor.encode("f".getBytes(US_ASCII)),
                "One byte must pad the output to eight characters.");
        assertEquals("MZXQ====", Base32Preprocessor.encode("fo".getBytes(US_ASCII)),
                "Two bytes must pad the output to eight characters.");
        assertEquals("MZXW6===", Base32Preprocessor.encode("foo".getBytes(US_ASCII)),
                "Three bytes must pad the output to eight characters.");
        assertEquals("MZXW6YQ=", Base32Preprocessor.encode("foob".getBytes(US_ASCII)),
                "Four bytes must pad the output to eight characters.");
        assertEquals("MZXW6YTB", Base32Preprocessor.encode("fooba".getBytes(US_ASCII)),
                "Five bytes must encode without padding.");
        assertEquals("MZXW6YTBOI======", Base32Preprocessor.encode("foobar".getBytes(US_ASCII)),
                "Six bytes must encode with six padding characters.");
    }

    @Test
    public void encodingIsTheInverseOfDecoding() {
        byte[] secret = new byte[20];
        for (int i = 0; i < secret.length; i++) {
            secret[i] = (byte) (i * 7 - 60);
        }

        assertArrayEquals(
                secret,
                Base32Preprocessor.decode(Base32Preprocessor.encode(secret)),
                "A generated 160 bit secret must survive a round trip through Base32.");
    }

    @Test
    public void decodingToleratesTheFormattingAClientMaySendBack() {
        assertArrayEquals(
                "foobar".getBytes(US_ASCII),
                Base32Preprocessor.decode("mzxw6ytboi======"),
                "A secret pasted back in lowercase or with padding must still decode.");
        assertArrayEquals(
                "foobar".getBytes(US_ASCII),
                Base32Preprocessor.decode("mzxw6ytboi"),
                "A secret pasted back without the padding must still decode.");
        assertArrayEquals(
                "foobar".getBytes(US_ASCII),
                Base32Preprocessor.decode("mzxw 6ytb oi"),
                "Whitespace a client inserted while displaying the secret must not break decoding.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void rejectsCharactersOutsideTheBase32Alphabet() {
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decode("MZXW6YT0"),
                "Zero is not in the RFC 4648 Base32 alphabet and must not be silently accepted.");
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decode("MZXW6YT1"),
                "One is not in the RFC 4648 Base32 alphabet and must not be silently accepted.");
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decode("MZXW6YT!"),
                "Punctuation must not be accepted as Base32.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void strictDecodingRejectsTrailingBitsThatNoEncoderWouldProduce() {
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decodeStrict("MZXW6YTBZ"),
                "Non canonical Base32 must be rejected so that one secret has only one text form.");
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decodeStrict("A"),
                "A single Base32 character cannot carry a byte and must be rejected.");
        assertThrows(IllegalArgumentException.class, () -> Base32Preprocessor.decodeStrict("AA=A"),
                "Padding in the middle of the text must be rejected rather than ignored.");
    }

    @Test
    public void strictDecodingAcceptsWhatTheEncoderProduces() {
        byte[] secret = "a-totp-shared-secret".getBytes(US_ASCII);

        assertArrayEquals(
                secret,
                Base32Preprocessor.decodeStrict(Base32Preprocessor.encode(secret)),
                "Canonical output of the encoder must pass the strict decoder.");
        assertArrayEquals(
                secret,
                Base32Preprocessor.decodeStrict(Base32Preprocessor.encode(secret).replace("=", "")),
                "The strict decoder must accept the same secret without padding.");
    }

    @Test
    public void padsEveryEncodedLengthToAWholeGroupOfEightCharacters() {
        for (int length = 1; length <= 20; length++) {
            String encoded = Base32Preprocessor.encode(new byte[length]);

            assertEquals(0, encoded.length() % 8,
                    "RFC 4648 output must be padded to a multiple of eight characters but was " + encoded + ".");
        }
    }
}
