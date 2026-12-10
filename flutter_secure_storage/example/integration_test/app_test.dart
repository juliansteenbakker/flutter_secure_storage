import 'dart:io' show Platform;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_secure_storage_example/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  group('Secure Storage Tests', () {
    testWidgets(
      'Android: deleteAll() must not clear other '
      'sharedPreferencesName namespace (regression #1023)',
      (tester) async {
        // This is a plugin-level regression test for:
        // https://github.com/juliansteenbakker/flutter_secure_storage/issues/1023
        //
        // The Android implementation must isolate namespaces created via
        // AndroidOptions.sharedPreferencesName. A deleteAll() issued against
        // one
        // namespace must not delete keys stored in another namespace.
        final pageObject = await _setupHomePage(tester);

        // Use the app's popup menu path to ensure the plugin is initialized and
        // stable before we run the direct namespace assertions below.
        await pageObject.deleteAll();

        const storageA = FlutterSecureStorage(
          aOptions: AndroidOptions(storageNamespace: 'namespace_a'),
        );
        const storageB = FlutterSecureStorage(
          aOptions: AndroidOptions(storageNamespace: 'namespace_b'),
        );

        const key = 'it_android_namespace_key';
        const valueA = 'value_a';
        const valueB = 'value_b';

        // Arrange
        await storageA.write(key: key, value: valueA);
        await storageB.write(key: key, value: valueB);

        // Act
        await storageB.deleteAll();

        // Assert
        final readA = await storageA.read(key: key);
        expect(
          readA,
          equals(valueA),
          reason: 'Deleting keys from namespace_b must not affect namespace_a',
        );
      },
      skip: !Platform.isAndroid,
    );

    testWidgets(
      'Android: namespaces with different cipher algorithms must not interfere '
      '(full storageNamespace isolation)',
      (tester) async {
        // This test verifies that storageNamespace provides full isolation:
        // data prefs, config markers, KeyStore aliases, and key storage.
        // Different namespaces can safely use different cipher algorithms
        // without conflicting KeyStore entries or wrapped keys.
        final pageObject = await _setupHomePage(tester);
        await pageObject.deleteAll();

        // Use different key cipher algorithms per namespace to test isolation
        const storageA = FlutterSecureStorage(
          aOptions: AndroidOptions(
            storageNamespace: 'namespace_alg_a',
            keyCipherAlgorithm: KeyCipherAlgorithm.AES_GCM_NoPadding,
          ),
        );
        // storageB uses default algorithms (OAEP/GCM) — distinct from storageA
        const storageB = FlutterSecureStorage(
          aOptions: AndroidOptions(storageNamespace: 'namespace_alg_b'),
        );

        const key = 'it_android_algorithm_isolation_key';
        const valueA = 'value_algorithm_a';
        const valueB = 'value_algorithm_b';

        // Arrange: Write values to both namespaces with different algorithms
        await storageA.write(key: key, value: valueA);
        await storageB.write(key: key, value: valueB);

        // Verify both can read their own values
        expect(await storageA.read(key: key), equals(valueA));
        expect(await storageB.read(key: key), equals(valueB));

        // Act: Force re-initialization by reading again (triggers config
        // marker checks). This simulates what happens when switching between
        // namespaces.
        final readA2 = await storageA.read(key: key);
        final readB2 = await storageB.read(key: key);

        // Assert: Both namespaces should still read their correct values.
        // With full storageNamespace isolation, each namespace has its own
        // KeyStore aliases and key storage, so different algorithms cannot
        // interfere.
        expect(
          readA2,
          equals(valueA),
          reason: 'Namespace A must read its value correctly even after '
              'namespace B initializes with different algorithms',
        );
        expect(
          readB2,
          equals(valueB),
          reason: 'Namespace B must read its value correctly even after '
              'namespace A initializes with different algorithms',
        );

        // Additional verification: Write new values and read back
        const newValueA = 'updated_value_a';
        const newValueB = 'updated_value_b';
        await storageA.write(key: key, value: newValueA);
        await storageB.write(key: key, value: newValueB);

        expect(await storageA.read(key: key), equals(newValueA));
        expect(await storageB.read(key: key), equals(newValueB));
      },
      skip: !Platform.isAndroid,
    );

    testWidgets('Add a Random Row', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      pageObject.verifyRowExists(0);
    });

    testWidgets('Edit a Row Value', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.editValue('Updated Row', 0);
      pageObject.verifyValue('Updated Row', 0);
    });

    testWidgets('Delete a Row', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.deleteRow(0);
      pageObject.verifyRowDoesNotExist(0);
    });

    testWidgets('Check Protected Data Availability', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.checkProtectedDataAvailability();
    });

    testWidgets('Contains Key for a Row', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.containsKeyForRow(0, expectedResult: true);
    });

    testWidgets('Read Value for a Row', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.editValue('Read Test', 0); // Ensure there's a value
      await pageObject.readValueForRow(
        0,
        expectedValue: 'Read Test',
      );
    });

    testWidgets('Add Multiple Rows and Verify', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.addRandomRow();
      pageObject
        ..verifyRowExists(0)
        ..verifyRowExists(1);
    });

    testWidgets('Edit Multiple Rows', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.addRandomRow();
      await pageObject.editValue('First Row', 0);
      await pageObject.editValue('Second Row', 1);
      pageObject
        ..verifyValue('First Row', 0)
        ..verifyValue('Second Row', 1);
    });

    testWidgets('Delete All Rows', (tester) async {
      final pageObject = await _setupHomePage(tester);
      await pageObject.addRandomRow();
      await pageObject.addRandomRow();
      await pageObject.deleteAll();
      pageObject
        ..verifyRowDoesNotExist(0)
        ..verifyRowDoesNotExist(1);
    });

    testWidgets('Enclave requested on iOS Simulator falls back gracefully',
        skip: !(Platform.isIOS &&
            Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      const key = 'it_enclave_sim_fallback_key';
      const value = 'sim_fallback_secret';

      // Write with enclave requested
      await storage.write(
        key: key,
        value: value,
        iOptions: const IOSOptions(useSecureEnclave: true),
      );

      // Read should succeed due to fallback
      final readBack = await storage.read(
        key: key,
        iOptions: const IOSOptions(useSecureEnclave: true),
      );
      expect(readBack, value);

      // Delete should also succeed
      await storage.delete(
        key: key,
        iOptions: const IOSOptions(useSecureEnclave: true),
      );
      final afterDelete = await storage.read(
        key: key,
        iOptions: const IOSOptions(useSecureEnclave: true),
      );
      expect(afterDelete, isNull);
    });

    testWidgets(
        'iOS device: baseline (useSecureEnclave=false) write/read/delete',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      const key = 'it_enclave_device_baseline_key';
      const value = 'device_baseline_secret';

      await storage.write(
        key: key,
        value: value,
        iOptions: IOSOptions.defaultOptions,
      );

      final readBack = await storage.read(
        key: key,
        iOptions: IOSOptions.defaultOptions,
      );
      expect(readBack, value);

      await storage.delete(
        key: key,
        iOptions: IOSOptions.defaultOptions,
      );
      final afterDelete = await storage.read(
        key: key,
        iOptions: IOSOptions.defaultOptions,
      );
      expect(afterDelete, isNull);
    });

    testWidgets(
        'iOS: read/write finds an item after IOSOptions.accessibility '
        'changes to a different level',
        skip: !Platform.isIOS, (tester) async {
      const storage = FlutterSecureStorage();
      const key = 'it_cross_accessibility_key';
      const firstUnlockOptions = IOSOptions(
        accessibility: KeychainAccessibility.first_unlock,
      );

      // Clean up any leftovers from a previous failed run, under either level.
      await storage.delete(key: key);
      await storage.delete(key: key, iOptions: firstUnlockOptions);

      // Write under the default accessibility level (unlocked).
      await storage.write(key: key, value: 'written_under_unlocked');

      // A read under a different level must still find the item:
      // kSecAttrAccessible filters the search, but keychain uniqueness on
      // account+service ignores it.
      final containsUnderOtherLevel = await storage.containsKey(
        key: key,
        iOptions: firstUnlockOptions,
      );
      expect(containsUnderOtherLevel, isTrue);

      final readUnderOtherLevel = await storage.read(
        key: key,
        iOptions: firstUnlockOptions,
      );
      expect(readUnderOtherLevel, 'written_under_unlocked');

      // A write under the new level must migrate the item rather than throw
      // errSecDuplicateItem.
      await storage.write(
        key: key,
        value: 'written_under_first_unlock',
        iOptions: firstUnlockOptions,
      );
      final readAfterMigration = await storage.read(
        key: key,
        iOptions: firstUnlockOptions,
      );
      expect(readAfterMigration, 'written_under_first_unlock');

      // Cleanup
      await storage.delete(key: key, iOptions: firstUnlockOptions);
    });

    group('iOS: migrateAccessibilityOnRead', skip: !Platform.isIOS, () {
      const storage = FlutterSecureStorage();
      const key = 'it_migrate_accessibility_key';
      const otherServiceOptions = IOSOptions(accountName: 'it_other_service');
      const migratingOptions = IOSOptions(
        accessibility: KeychainAccessibility.first_unlock,
        migrateAccessibilityOnRead: true,
      );

      Future<void> deleteAll() async {
        // A delete ignores the accessibility level, so this removes the key
        // under any level.
        await storage.delete(key: key);
        await storage.delete(key: key, iOptions: otherServiceOptions);
      }

      setUp(deleteAll);
      tearDown(deleteAll);

      testWidgets('a read moves an item found under another level',
          (tester) async {
        await storage.write(key: key, value: 'value');
        expect(await _accessibilityLevels(key), ['unlocked']);

        final value = await storage.read(key: key, iOptions: migratingOptions);

        expect(value, 'value');
        expect(await _accessibilityLevels(key), ['first_unlock']);
      });

      testWidgets('a read without the option leaves the item where it is',
          (tester) async {
        await storage.write(key: key, value: 'value');

        final value = await storage.read(
          key: key,
          iOptions: const IOSOptions(
            accessibility: KeychainAccessibility.first_unlock,
          ),
        );

        expect(value, 'value');
        expect(await _accessibilityLevels(key), ['unlocked']);
      });

      testWidgets('a read moves only the item it read', (tester) async {
        // The same key in another service, which the move must leave alone.
        await storage.write(key: key, value: 'value');
        await storage.write(
          key: key,
          value: 'other value',
          iOptions: otherServiceOptions,
        );

        await storage.read(key: key, iOptions: migratingOptions);

        expect(await _accessibilityLevels(key), ['first_unlock']);
        expect(
          await _accessibilityLevels(key, service: 'it_other_service'),
          ['unlocked'],
        );
      });

      testWidgets('a read of a missing key creates nothing', (tester) async {
        final value = await storage.read(key: key, iOptions: migratingOptions);

        expect(value, isNull);
        expect(await _accessibilityLevels(key), isEmpty);
      });

      testWidgets('a read moves an item from every level to every other',
          (tester) async {
        // `passcode` is left out: the simulator has no passcode to add it.
        const levels = [
          KeychainAccessibility.unlocked,
          KeychainAccessibility.unlocked_this_device,
          KeychainAccessibility.first_unlock,
          KeychainAccessibility.first_unlock_this_device,
        ];
        for (final from in levels) {
          for (final to in levels.where((level) => level != from)) {
            final reason = '${from.name} -> ${to.name}';
            await storage.write(
              key: key,
              value: 'value',
              iOptions: IOSOptions(accessibility: from),
            );

            final value = await storage.read(
              key: key,
              iOptions: IOSOptions(
                  accessibility: to, migrateAccessibilityOnRead: true),
            );

            expect(value, 'value', reason: reason);
            expect(await _accessibilityLevels(key), [to.name], reason: reason);
            await deleteAll();
          }
        }
      });

      testWidgets('a moved item stays where it is and keeps working',
          (tester) async {
        await storage.write(key: key, value: 'value');
        await storage.read(key: key, iOptions: migratingOptions);

        // Read again, with the option and with the old level.
        expect(
          await storage.read(key: key, iOptions: migratingOptions),
          'value',
        );
        expect(await storage.read(key: key), 'value');
        expect(
          await storage.containsKey(key: key, iOptions: migratingOptions),
          isTrue,
        );
        expect(await _accessibilityLevels(key), ['first_unlock']);

        // A write under the new level updates the item in place.
        await storage.write(
          key: key,
          value: 'new value',
          iOptions: migratingOptions,
        );
        expect(
          await storage.read(key: key, iOptions: migratingOptions),
          'new value',
        );
        expect(await _accessibilityLevels(key), ['first_unlock']);
      });

      testWidgets('a read moves a synchronizable item', (tester) async {
        await storage.write(
          key: key,
          value: 'value',
          iOptions: const IOSOptions(synchronizable: true),
        );

        final value = await storage.read(
          key: key,
          iOptions: const IOSOptions(
            accessibility: KeychainAccessibility.first_unlock,
            synchronizable: true,
            migrateAccessibilityOnRead: true,
          ),
        );

        expect(value, 'value');
        expect(
          await _accessibilityLevels(key, synchronizable: true),
          ['first_unlock'],
        );
      });

      testWidgets(
          'a synchronizable item moved to a ThisDeviceOnly level ends up '
          'where a write would put it', (tester) async {
        const thisDeviceOptions = IOSOptions(
          accessibility: KeychainAccessibility.first_unlock_this_device,
          synchronizable: true,
          migrateAccessibilityOnRead: true,
        );

        // Where a plain write puts it.
        await storage.write(
          key: key,
          value: 'value',
          iOptions: thisDeviceOptions,
        );
        final written = await _accessibilityLevels(key, synchronizable: true);
        await deleteAll();

        // Where a move puts it.
        await storage.write(
          key: key,
          value: 'value',
          iOptions: const IOSOptions(synchronizable: true),
        );
        final value = await storage.read(key: key, iOptions: thisDeviceOptions);

        expect(value, 'value');
        expect(written, ['first_unlock_this_device']);
        expect(await _accessibilityLevels(key, synchronizable: true), written);
      });

      testWidgets('a read moves an item written before 0.3.0', (tester) async {
        // The SecAccessControl envelope, found by the legacy fallback.
        expect(await _writeLegacyItem(key, 'value', level: 'unlocked'), 0);

        final value = await storage.read(key: key, iOptions: migratingOptions);

        expect(value, 'value');
        expect(await _accessibilityLevels(key), ['first_unlock']);
        expect(
          await storage.read(key: key, iOptions: migratingOptions),
          'value',
        );
      });
    });

    testWidgets(
        'iOS device: useSecureEnclave=true with non-prompting access control (applicationPassword) write/read/delete',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      const key = 'it_enclave_device_enabled_key';
      const value = 'device_enclave_secret';

      await storage.write(
        key: key,
        value: value,
        // Use a non-prompting flag to make test automation stable.
        iOptions: const IOSOptions(
          useSecureEnclave: true,
          accessControlFlags: [AccessControlFlag.applicationPassword],
        ),
      );

      final readBack = await storage.read(
        key: key,
        iOptions: const IOSOptions(
          useSecureEnclave: true,
          accessControlFlags: [AccessControlFlag.applicationPassword],
        ),
      );
      expect(readBack, value);

      await storage.delete(
        key: key,
        iOptions: const IOSOptions(
          useSecureEnclave: true,
          accessControlFlags: [AccessControlFlag.applicationPassword],
        ),
      );
      final afterDelete = await storage.read(
        key: key,
        iOptions: const IOSOptions(
          useSecureEnclave: true,
          accessControlFlags: [AccessControlFlag.applicationPassword],
        ),
      );
      expect(afterDelete, isNull);
    });

    // Note: On real devices, Secure Enclave will prompt for device
    // passcode/biometrics. Enter your device passcode when prompted - it should
    // only prompt once per test run due to LAContext reuse (30 second window).
    testWidgets('iOS device: readAll with Secure Enclave items',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      // Use default userPresence (no applicationPassword) - should work with
      // device passcode
      const enclaveOptions = IOSOptions(
        useSecureEnclave: true,
        // accessControlFlags defaults to userPresence which works with device
        // passcode
      );

      // Write multiple Secure Enclave items
      await storage.write(
        key: 'enclave_key1',
        value: 'enclave_value1',
        iOptions: enclaveOptions,
      );
      await storage.write(
        key: 'enclave_key2',
        value: 'enclave_value2',
        iOptions: enclaveOptions,
      );
      await storage.write(
        key: 'enclave_key3',
        value: 'enclave_value3',
        iOptions: enclaveOptions,
      );

      // Read all items
      final allItems = await storage.readAll(iOptions: enclaveOptions);

      // Verify all items are returned
      expect(allItems, isNotNull);
      final items = allItems;
      expect(items.length, greaterThanOrEqualTo(3));
      expect(items['enclave_key1'], 'enclave_value1');
      expect(items['enclave_key2'], 'enclave_value2');
      expect(items['enclave_key3'], 'enclave_value3');

      // Cleanup
      await storage.delete(key: 'enclave_key1', iOptions: enclaveOptions);
      await storage.delete(key: 'enclave_key2', iOptions: enclaveOptions);
      await storage.delete(key: 'enclave_key3', iOptions: enclaveOptions);
    });

    testWidgets(
        'iOS device: readAll with mixed Secure Enclave and standard items',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      // Use default userPresence - should work with device passcode
      const enclaveOptions = IOSOptions(
        useSecureEnclave: true,
      );
      const standardOptions = IOSOptions.defaultOptions;

      // Write Secure Enclave item
      await storage.write(
        key: 'mixed_enclave_key',
        value: 'enclave_value',
        iOptions: enclaveOptions,
      );

      // Write standard item
      await storage.write(
        key: 'mixed_standard_key',
        value: 'standard_value',
        iOptions: standardOptions,
      );

      // Read all with Secure Enclave enabled - should return both
      final allItems = await storage.readAll(iOptions: enclaveOptions);

      // Verify both items are returned
      expect(allItems, isNotNull);
      final items = allItems;
      expect(items.containsKey('mixed_enclave_key'), isTrue);
      expect(items['mixed_enclave_key'], 'enclave_value');
      expect(items.containsKey('mixed_standard_key'), isTrue);
      expect(items['mixed_standard_key'], 'standard_value');

      // Cleanup
      await storage.delete(key: 'mixed_enclave_key', iOptions: enclaveOptions);
      await storage.delete(
        key: 'mixed_standard_key',
        iOptions: standardOptions,
      );
    });

    // Android Algorithm Migration Tests
    testWidgets(
      'Android: data remains readable without migration when algorithms '
      'unchanged',
      skip: !Platform.isAndroid,
      (tester) async {
        // Uses all defaults (OAEP/GCM + migrateOnAlgorithmChange: true)
        const storage = FlutterSecureStorage();

        await storage.deleteAll();
        await storage.write(
          key: 'no_migration_key',
          value: 'no_migration_value',
        );

        // Read back with same options — no migration should occur
        final value = await storage.read(key: 'no_migration_key');
        expect(value, 'no_migration_value');

        await storage.deleteAll();
      },
    );

    testWidgets(
      'Android: data written before switching to storageNamespace '
      'must remain readable (#1126)',
      skip: !Platform.isAndroid,
      (tester) async {
        // Write using the default configuration, as a pre-v11 app would.
        const legacy = FlutterSecureStorage();

        await legacy.deleteAll();
        await legacy.write(
          key: 'namespace_migration_key',
          value: 'written_before_migration',
        );
        expect(
          await legacy.read(key: 'namespace_migration_key'),
          'written_before_migration',
        );

        // Switch to storageNamespace, as the v10 deprecation advised.
        // The namespace matches the default prefs name, so the data file is
        // unchanged and only the wrapped key and KeyStore alias move.
        const namespaced = FlutterSecureStorage(
          aOptions: AndroidOptions(storageNamespace: 'FlutterSecureStorage'),
        );

        expect(
          await namespaced.read(key: 'namespace_migration_key'),
          'written_before_migration',
          reason: 'Switching to storageNamespace must not orphan existing data',
        );

        await legacy.deleteAll();
      },
    );

    testWidgets(
        'iOS device: item written without SE returns null when read with SE',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      const key = 'it_se_existing_data_key';
      const value = 'existing_value';

      // Write without Secure Enclave (standard Keychain).
      await storage.write(
        key: key,
        value: value,
        iOptions: IOSOptions.defaultOptions,
      );

      // Reading the same key with useSecureEnclave=true should return null
      // because no SE-wrapped companion key exists for this item.
      final readWithSE = await storage.read(
        key: key,
        iOptions: const IOSOptions(useSecureEnclave: true),
      );
      expect(readWithSE, isNull);

      // The original item is still accessible via the standard path.
      final readWithoutSE = await storage.read(
        key: key,
        iOptions: IOSOptions.defaultOptions,
      );
      expect(readWithoutSE, value);

      // Cleanup.
      await storage.delete(key: key, iOptions: IOSOptions.defaultOptions);
    });

    testWidgets('iOS device: deleteAll with Secure Enclave items',
        skip: !(Platform.isIOS &&
            !Platform.environment.containsKey('SIMULATOR_DEVICE_NAME')),
        (tester) async {
      const storage = FlutterSecureStorage();
      // Use default userPresence - should work with device passcode
      const enclaveOptions = IOSOptions(
        useSecureEnclave: true,
      );

      // Write multiple Secure Enclave items
      await storage.write(
        key: 'delete_all_key1',
        value: 'value1',
        iOptions: enclaveOptions,
      );
      await storage.write(
        key: 'delete_all_key2',
        value: 'value2',
        iOptions: enclaveOptions,
      );

      // Verify items exist
      final beforeDelete = await storage.readAll(iOptions: enclaveOptions);
      expect(beforeDelete, isNotNull);
      final beforeItems = beforeDelete;
      expect(beforeItems.containsKey('delete_all_key1'), isTrue);
      expect(beforeItems.containsKey('delete_all_key2'), isTrue);

      // Delete all items
      await storage.deleteAll(iOptions: enclaveOptions);

      // Verify all items are deleted (including wrapped keys)
      final afterDelete = await storage.readAll(iOptions: enclaveOptions);
      expect(afterDelete.isEmpty, isTrue);
      expect(
        await storage.read(key: 'delete_all_key1', iOptions: enclaveOptions),
        isNull,
      );
      expect(
        await storage.read(key: 'delete_all_key2', iOptions: enclaveOptions),
        isNull,
      );
    });
  });
}

Duration duration = const Duration(milliseconds: 300);

const _keychainTestChannel = MethodChannel(
  'flutter_secure_storage_example/keychain_test',
);

/// The accessibility level of each item stored for [key] in [service], read
/// through the example app's test channel as the plugin doesn't expose it.
Future<List<String>> _accessibilityLevels(
  String key, {
  String service = AppleOptions.defaultAccountName,
  bool synchronizable = false,
}) async {
  final levels = await _keychainTestChannel.invokeListMethod<String>(
    'accessibilityLevels',
    {'key': key, 'service': service, 'synchronizable': synchronizable},
  );
  return levels ?? [];
}

/// Writes [key] the way plugin versions prior to 0.3.0 did, under a
/// SecAccessControl envelope at [level]. Returns the OSStatus.
Future<int?> _writeLegacyItem(
  String key,
  String value, {
  required String level,
  String service = AppleOptions.defaultAccountName,
}) =>
    _keychainTestChannel.invokeMethod<int>('writeLegacyItem', {
      'key': key,
      'service': service,
      'value': value,
      'level': level,
    });

Future<HomePageObject> _setupHomePage(WidgetTester tester) async {
  await tester.pumpWidget(const MaterialApp(home: HomePage()));
  await tester.pumpAndSettle(duration);
  final pageObject = HomePageObject(tester);
  await pageObject.deleteAll();
  return pageObject;
}

class HomePageObject {
  HomePageObject(this.tester);

  final WidgetTester tester;
  final Finder _addRandomButton = find.byKey(const Key('add_random'));
  final Finder _deleteAllButton = find.byKey(const Key('delete_all'));
  final Finder _popupMenuButton = find.byKey(const Key('popup_menu'));
  final Finder _protectedDataButton =
      find.byKey(const Key('is_protected_data_available'));

  Future<void> deleteAll() async {
    await _tap(_popupMenuButton);
    await _tap(_deleteAllButton);
  }

  Future<void> addRandomRow() async {
    await _tap(_addRandomButton);
  }

  Future<void> editValue(String newValue, int index) async {
    await _tap(find.byKey(Key('popup_row_$index')));
    await _tap(find.byKey(Key('edit_row_$index')));

    final textField = find.byKey(const Key('value_field'));
    expect(textField, findsOneWidget, reason: 'Value text field not found');
    await tester.enterText(textField, newValue);
    await tester.pumpAndSettle(duration);

    await _tap(find.byKey(const Key('save')));

    await Future<void>.delayed(const Duration(seconds: 1));
    await tester.pumpAndSettle(duration);
  }

  Future<void> deleteRow(int index) async {
    await _tap(find.byKey(Key('popup_row_$index')));
    await _tap(find.byKey(Key('delete_row_$index')));
  }

  Future<void> checkProtectedDataAvailability() async {
    await _tap(_popupMenuButton);
    await _tap(_protectedDataButton);
  }

  Future<void> containsKeyForRow(
    int index, {
    required bool expectedResult,
  }) async {
    await _tap(find.byKey(Key('popup_row_$index')));
    await _tap(find.byKey(Key('contains_row_$index')));

    final keyFinder = find.byKey(Key('key_row_$index'));
    expect(keyFinder, findsOneWidget, reason: 'Row $index not found');
    final keyWidget = tester.widget<Text>(keyFinder);

    // Enter key in the dialog
    final textField = find.byKey(const Key('key_field'));
    expect(textField, findsOneWidget);
    await tester.enterText(textField, keyWidget.data!);
    await tester.pumpAndSettle(duration);

    // Confirm the action
    await tester.tap(find.text('OK'));
    await tester.pumpAndSettle(duration);

    // Verify the SnackBar message
    final expectedText = 'Contains Key: $expectedResult';
    expect(find.textContaining(expectedText), findsOneWidget);
  }

  Future<void> readValueForRow(
    int index, {
    required String expectedValue,
  }) async {
    await _tap(find.byKey(Key('popup_row_$index')));
    await _tap(find.byKey(Key('read_row_$index')));

    final keyFinder = find.byKey(Key('key_row_$index'));
    expect(keyFinder, findsOneWidget, reason: 'Row $index not found');
    final keyWidget = tester.widget<Text>(keyFinder);

    // Enter key in the dialog
    final textField = find.byKey(const Key('key_field'));
    expect(textField, findsOneWidget);
    await tester.enterText(textField, keyWidget.data!);
    await tester.pumpAndSettle(duration);

    // Confirm the action
    await tester.tap(find.text('OK'));
    await tester.pumpAndSettle(duration);

    // Verify the SnackBar message
    expect(find.text('value: $expectedValue'), findsOneWidget);
  }

  void verifyValue(String expectedValue, int index) {
    final valueFinder = find.byKey(Key('value_row_$index'));
    expect(valueFinder, findsOneWidget, reason: 'Row $index not found');
    final textWidget = tester.widget<Text>(valueFinder);
    expect(
      textWidget.data,
      equals(expectedValue),
      reason: 'Expected "$expectedValue" but found "${textWidget.data}" in row '
          '$index',
    );
  }

  void verifyRowExists(int index) {
    expect(
      find.byKey(Key('value_row_$index')),
      findsOneWidget,
      reason: 'Expected row $index to exist',
    );
  }

  void verifyRowDoesNotExist(int index) {
    expect(
      find.byKey(Key('value_row_$index')),
      findsNothing,
      reason: 'Expected row $index to be absent',
    );
  }

  Future<void> _tap(Finder finder) async {
    expect(
      finder,
      findsOneWidget,
      reason: 'Widget not found for tapping: $finder',
    );
    await tester.tap(finder);
    await tester.pumpAndSettle(duration);
  }
}
