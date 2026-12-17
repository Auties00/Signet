package com.github.auties00.signet.voprf;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.VoprfKeyAgreement;

/// A key agreement created without `KeyAgreement.getInstance`, which on the Oracle JDK authenticates the provider.
public final class UncheckedKeyAgreement extends VoprfKeyAgreement {
    /// Creates a key agreement that is not initialized.
    public UncheckedKeyAgreement() {
        super(new AcsVoprf(), Signet.provider());
    }
}
