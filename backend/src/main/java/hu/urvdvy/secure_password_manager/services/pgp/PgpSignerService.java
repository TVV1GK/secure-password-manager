package hu.urvdvy.secure_password_manager.services.pgp;

import java.io.IOException;

import org.bouncycastle.openpgp.PGPException;

public interface PgpSignerService {

    String signAndArmor(String payload, String fileName) throws PGPException, IOException;

    String getArmoredPublicKey() throws PGPException, IOException;
}
