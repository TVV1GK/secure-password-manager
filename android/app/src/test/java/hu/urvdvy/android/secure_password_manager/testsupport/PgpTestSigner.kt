package hu.urvdvy.android.secure_password_manager.testsupport

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKeyRing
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

    fun generateKeyPair(): BcPGPKeyPair {
        val generator = RSAKeyPairGenerator().apply {
            init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), SecureRandom(), 2048, 80))
        }
        return BcPGPKeyPair(
            PublicKeyPacket.VERSION_4,
            PublicKeyAlgorithmTags.RSA_GENERAL,
            generator.generateKeyPair(),
            Date()
        )
    }

    val keyPair: BcPGPKeyPair by lazy { generateKeyPair() }

    fun certificateOf(keyPair: BcPGPKeyPair): ByteArray =
        PGPPublicKeyRing(listOf(keyPair.publicKey)).encoded

    fun certificate(): ByteArray = certificateOf(keyPair)

    fun unrelatedCertificate(): ByteArray = certificateOf(generateKeyPair())

    fun sign(
        embeddedText: String,
        keyPair: BcPGPKeyPair = PgpTestSigner.keyPair,
        includeSignature: Boolean = true,
        signedText: String = embeddedText,
    ): String = sign(
        embeddedText.toByteArray(StandardCharsets.UTF_8),
        keyPair,
        includeSignature,
        signedText.toByteArray(StandardCharsets.UTF_8),
    )

    fun sign(
        payloadBytes: ByteArray,
        keyPair: BcPGPKeyPair = PgpTestSigner.keyPair,
        includeSignature: Boolean = true,
        signedBytes: ByteArray = payloadBytes,
    ): String {
        val signatureGenerator = PGPSignatureGenerator(
            BcPGPContentSignerBuilder(
                PublicKeyAlgorithmTags.RSA_GENERAL,
                HashAlgorithmTags.SHA256
            ),
            keyPair.publicKey,
        ).apply { init(PGPSignature.BINARY_DOCUMENT, keyPair.privateKey) }
        signatureGenerator.update(signedBytes)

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
