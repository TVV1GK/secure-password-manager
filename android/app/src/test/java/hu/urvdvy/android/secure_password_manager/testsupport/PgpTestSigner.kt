package hu.urvdvy.android.secure_password_manager.testsupport

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Date

object PgpTestSigner {

    private val keyPair: BcPGPKeyPair by lazy {
        val generator = RSAKeyPairGenerator().apply {
            init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), SecureRandom(), 2048, 80))
        }
        BcPGPKeyPair(
            PublicKeyPacket.VERSION_4,
            PublicKeyAlgorithmTags.RSA_GENERAL,
            generator.generateKeyPair(),
            Date()
        )
    }

    fun sign(text: String, includeSignature: Boolean = true): String =
        sign(text.toByteArray(StandardCharsets.UTF_8), includeSignature)

    fun sign(payloadBytes: ByteArray, includeSignature: Boolean = true): String {
        val signatureGenerator = PGPSignatureGenerator(
            BcPGPContentSignerBuilder(
                PublicKeyAlgorithmTags.RSA_GENERAL,
                HashAlgorithmTags.SHA256
            ),
            keyPair.publicKey,
        ).apply { init(PGPSignature.BINARY_DOCUMENT, keyPair.privateKey) }
        signatureGenerator.update(payloadBytes)

        val messageBytes = ByteArrayOutputStream()
        ArmoredOutputStream(messageBytes).use { armoredOut ->
            if (includeSignature) {
                signatureGenerator.generateOnePassVersion(false).encode(armoredOut)
            }
            PGPLiteralDataGenerator().open(
                armoredOut,
                PGPLiteralData.BINARY,
                "test.txt",
                payloadBytes.size.toLong(),
                Date()
            )
                .use { literalOut -> literalOut.write(payloadBytes) }
            if (includeSignature) {
                signatureGenerator.generate().encode(armoredOut)
            }
        }
        return messageBytes.toString(StandardCharsets.UTF_8)
    }
}
