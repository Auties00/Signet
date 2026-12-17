package com.github.auties00.signet.provider;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.signature.XEdDSASignature;
import com.github.auties00.signet.signature.XVEdDSASignature;
import com.github.auties00.signet.voprf.AcsVoprf;
import com.github.auties00.signet.voprf.VoprfKeyPairGenerator;

import java.io.Serial;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.List;
import java.util.function.Supplier;

/// The provider that creates the engines of Signet.
public final class SignetProvider extends Provider {
    /// The provider [Signet#provider()] returns.
    public static final SignetProvider INSTANCE = new SignetProvider();

    /// The version of the serialized form, which has no state.
    @Serial
    private static final long serialVersionUID = 1L;

    /// Registers every algorithm; the service loader and the security properties of the JDK create providers with it.
    public SignetProvider() {
        super("Signet", "0.1", "Signet: XEdDSA, XVEdDSA and ACS-VOPRF over Curve25519");
        register("Signature", Signet.XEDDSA, XEdDSASignature.class, XEdDSASignature::new);
        register("Signature", Signet.XVEDDSA, XVEdDSASignature.class, XVEdDSASignature::new);
        register("KeyAgreement", Signet.ACS_VOPRF, AcsVoprf.class, AcsVoprf::new);
        register("KeyPairGenerator", Signet.ACS_VOPRF, VoprfKeyPairGenerator.class, VoprfKeyPairGenerator::new);
    }

    /// Adds a service that creates engines with `factory`.
    private <T> void register(String type, String algorithm, Class<T> implementation, Supplier<T> factory) {
        putService(new EngineService(this, type, algorithm, implementation.getName(), factory));
    }

    /// A service that calls a constructor itself, because its class is in a package this module does not export.
    private static final class EngineService extends Service {
        /// The constructor of the engines.
        private final Supplier<?> factory;

        /// Creates the service, without aliases or attributes.
        private EngineService(Provider provider, String type, String algorithm, String className, Supplier<?> factory) {
            super(provider, type, algorithm, className, List.of(), null);
            this.factory = factory;
        }

        @Override
        public Object newInstance(Object constructorParameter) throws NoSuchAlgorithmException {
            if (constructorParameter != null) {
                throw new NoSuchAlgorithmException(getAlgorithm() + " takes no constructor parameter");
            }
            return factory.get();
        }
    }
}
