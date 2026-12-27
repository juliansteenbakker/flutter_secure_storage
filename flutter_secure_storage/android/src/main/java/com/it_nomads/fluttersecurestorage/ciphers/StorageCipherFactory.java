package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.util.Base64;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;
import com.it_nomads.fluttersecurestorage.NamespacedConfigSource;

import java.util.Arrays;

import javax.crypto.Cipher;

public class StorageCipherFactory {
    private static final String ELEMENT_PREFERENCES_ALGORITHM_PREFIX = "FlutterSecureSAlgorithm";
    private static final String ELEMENT_PREFERENCES_ALGORITHM_KEY = ELEMENT_PREFERENCES_ALGORITHM_PREFIX + "Key";
    private static final String ELEMENT_PREFERENCES_ALGORITHM_STORAGE = ELEMENT_PREFERENCES_ALGORITHM_PREFIX + "Storage";
    private static final KeyCipherAlgorithm DEFAULT_KEY_ALGORITHM = KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding;
    private static final StorageCipherAlgorithm DEFAULT_STORAGE_ALGORITHM = StorageCipherAlgorithm.AES_GCM_NoPadding;

    private final KeyCipherAlgorithm savedKeyAlgorithm;
    private final StorageCipherAlgorithm savedStorageAlgorithm;
    private final KeyCipherAlgorithm currentKeyAlgorithm;
    private final StorageCipherAlgorithm currentStorageAlgorithm;
    private final FlutterSecureStorageConfig config;

    public StorageCipherFactory(NamespacedConfigSource configSource, String keyCipherAlgorithm, String storageCipherAlgorithm, FlutterSecureStorageConfig config) {
        this.config = config;
        final String savedKeyCipherAlgorithm = configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_KEY, null);
        final String savedStorageCipherAlgorithm = configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, null);

        if (savedKeyCipherAlgorithm == null || savedStorageCipherAlgorithm == null) {
            // No algorithm markers exist, treat as a fresh install using current defaults.
            // v11 requires users to have migrated through v10 first; data from v9 or earlier
            // without markers is treated as if it uses the current defaults.
            savedKeyAlgorithm = DEFAULT_KEY_ALGORITHM;
            savedStorageAlgorithm = DEFAULT_STORAGE_ALGORITHM;
        } else {
            savedKeyAlgorithm = KeyCipherAlgorithm.fromString(savedKeyCipherAlgorithm);
            savedStorageAlgorithm = StorageCipherAlgorithm.fromString(savedStorageCipherAlgorithm);
        }

        final StorageCipherAlgorithm currentStorageAlgorithmTmp = StorageCipherAlgorithm.fromString(storageCipherAlgorithm);
        currentStorageAlgorithm = (currentStorageAlgorithmTmp.minVersionCode <= Build.VERSION.SDK_INT) ? currentStorageAlgorithmTmp : DEFAULT_STORAGE_ALGORITHM;

        // Set current key algorithm with version check
        final KeyCipherAlgorithm currentKeyAlgorithmTmp = KeyCipherAlgorithm.fromString(keyCipherAlgorithm);
        currentKeyAlgorithm = (currentKeyAlgorithmTmp.minVersionCode <= Build.VERSION.SDK_INT) ? currentKeyAlgorithmTmp : DEFAULT_KEY_ALGORITHM;

        if (savedKeyCipherAlgorithm == null || savedStorageCipherAlgorithm == null) {
            // Don't write algorithm markers during migrateWithBackup
            // (the migration flow writes them at step 7 after success).
            // The same goes for any other migration: until it is done, the values still use
            // the defaults above.
            boolean migrationPending = requiresReEncryption() && config.shouldMigrateOnAlgorithmChange();
            if (!config.shouldMigrateWithBackup() && !migrationPending) {
                final SharedPreferences.Editor source = configSource.edit();
                storeCurrentAlgorithms(source);
                source.apply();
            }
        }
    }

    public boolean requiresReEncryption() {
        return savedKeyAlgorithm != currentKeyAlgorithm || savedStorageAlgorithm != currentStorageAlgorithm;
    }

    public boolean changedKeyAlgorithm() {
        return savedKeyAlgorithm != currentKeyAlgorithm;
    }

    public StorageCipher getSavedStorageCipher(Context context, Cipher cipher) throws Exception {
        final KeyCipher keyCipher = savedKeyAlgorithm.keyCipher.apply(context, config);
        return createStorageCipher(context, keyCipher, cipher, savedStorageAlgorithm);
    }

    public StorageCipher getCurrentStorageCipher(Context context, Cipher cipher) throws Exception {
        final KeyCipher keyCipher = currentKeyAlgorithm.keyCipher.apply(context, config);
        return createStorageCipher(context, keyCipher, cipher, currentStorageAlgorithm);
    }

    /**
     * Dynamically selects the appropriate StorageCipher implementation based on
     * the KeyCipher type and StorageCipherAlgorithm.
     */
    /* package */ StorageCipher createStorageCipher(Context context, KeyCipher keyCipher,
                                               Cipher cipher, StorageCipherAlgorithm algorithm) throws Exception {
        // For AES_GCM_NoPadding, choose implementation based on KeyCipher type
        if (algorithm == StorageCipherAlgorithm.AES_GCM_NoPadding) {
            if (isKeyStoreKeyCipher(keyCipher)) {
                // Use KeyStore-based implementation (biometric/PIN auth capable)
                return new StorageCipherImplementationAES23(context, keyCipher, cipher, config);
            } else {
                // Use RSA-wrapped implementation (standard secure storage)
                return new StorageCipherImplementationGCM(context, keyCipher, cipher, config);
            }
        }

        // For other algorithms, use the function from enum
        if (algorithm.storageCipher == null) {
            throw new Exception("No implementation available for algorithm: " + algorithm.name());
        }
        return algorithm.storageCipher.apply(context, keyCipher, cipher, config);
    }

    /**
     * Checks if the KeyCipher uses KeyStore (AES) vs RSA wrapping.
     */
    private boolean isKeyStoreKeyCipher(KeyCipher keyCipher) {
        return keyCipher instanceof KeyCipherImplementationAES23;
    }

    public KeyCipher getCurrentKeyCipher(Context context) throws Exception {
        return currentKeyAlgorithm.keyCipher.apply(context, config);
    }

    /**
     * Gets the cipher of the current biometric key for a migration to it. A key that protects no
     * app key is replaced, because an earlier attempt may have created it with another
     * biometricType. So is a key that is lost, for example because of a new fingerprint.
     */
    public Cipher getCurrentCipherForMigration(Context context) throws Exception {
        SharedPreferences keys = context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
        if (!StorageCipherImplementationAES23.hasApplicationKey(keys) || KeyCipherImplementationAES23.isKeyLost(context, config)) {
            deleteCurrentKeyAndAppKey(context);
        }
        try {
            return getCurrentKeyCipher(context).getCipher(context);
        } catch (KeyPermanentlyInvalidatedException e) {
            deleteCurrentKeyAndAppKey(context);
            return getCurrentKeyCipher(context).getCipher(context);
        }
    }

    /** Whether the saved biometric key is gone or can't be loaded any more. Creating its KeyCipher would make a new key, or fail. */
    public boolean isSavedBiometricKeyLost(Context context) throws Exception {
        return KeyCipherImplementationAES23.isKeyLost(context, config);
    }

    /** Whether the biometric key is still the one this cipher was created for. */
    public boolean isUpToDate(Context context, Cipher biometricCipher) {
        String iv = context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE)
                .getString(KeyCipherImplementationAES23.SHARED_PREFERENCES_KEY, null);
        return iv != null && Arrays.equals(Base64.decode(iv, Base64.DEFAULT), biometricCipher.getIV());
    }

    /** Deletes the current key and the app key it protects. */
    public void deleteCurrentKeyAndAppKey(Context context) throws Exception {
        deleteKey(context, currentKeyAlgorithm);
    }

    /** Deletes the saved key and the app key it protects. */
    public void deleteSavedKeyAndAppKey(Context context) throws Exception {
        deleteKey(context, savedKeyAlgorithm);
    }

    private void deleteKey(Context context, KeyCipherAlgorithm algorithm) throws Exception {
        boolean biometric = algorithm == KeyCipherAlgorithm.AES_GCM_NoPadding;
        context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE).edit()
                .remove(biometric ? StorageCipherImplementationAES23.APP_KEY_PREF : StorageCipherImplementationGCM.WRAPPED_KEY_PREF)
                .commit();
        if (biometric) {
            KeyCipherImplementationAES23.deleteKey(context, config);
        } else {
            algorithm.keyCipher.apply(context, config).deleteKey();
        }
    }

    public KeyCipher getSavedKeyCipher(Context context) throws Exception {
        return savedKeyAlgorithm.keyCipher.apply(context, config);
    }

    /**
     * The saved key algorithm resolved at construction time. Prefer this over re-reading
     * readSavedKeyAlgorithm(configSource) afterwards, since the constructor may have already
     * written the current markers there.
     */
    public KeyCipherAlgorithm getSavedKeyAlgorithm() {
        return savedKeyAlgorithm;
    }

    public KeyCipherAlgorithm getCurrentKeyAlgorithm() {
        return currentKeyAlgorithm;
    }

    /** Reads the saved key-cipher marker, or null if none was ever written. */
    public static String readSavedKeyAlgorithm(NamespacedConfigSource configSource) {
        return configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_KEY, null);
    }

    /** Reads the saved storage-cipher marker, or null if none was ever written. */
    public static String readSavedStorageAlgorithm(NamespacedConfigSource configSource) {
        return configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, null);
    }

    public void storeCurrentAlgorithms(SharedPreferences.Editor editor) {
        editor.putString(ELEMENT_PREFERENCES_ALGORITHM_KEY, currentKeyAlgorithm.name());
        editor.putString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, currentStorageAlgorithm.name());
    }
}
