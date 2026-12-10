import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    registerKeychainTestChannel(with: engineBridge.pluginRegistry)
  }

  /// Lets the integration tests read the accessibility level an item is stored under,
  /// which the plugin's API doesn't expose. Test support only, not part of the example.
  private func registerKeychainTestChannel(with registry: FlutterPluginRegistry) {
    guard let registrar = registry.registrar(forPlugin: "KeychainTestChannel") else { return }

    let channel = FlutterMethodChannel(
      name: "flutter_secure_storage_example/keychain_test",
      binaryMessenger: registrar.messenger()
    )
    channel.setMethodCallHandler { call, result in
      guard let arguments = call.arguments as? [String: Any],
        let key = arguments["key"] as? String,
        let service = arguments["service"] as? String
      else {
        result(FlutterMethodNotImplemented)
        return
      }
      switch call.method {
      case "accessibilityLevels":
        let synchronizable = arguments["synchronizable"] as? Bool ?? false
        result(Self.accessibilityLevels(key: key, service: service, synchronizable: synchronizable))
      case "writeLegacyItem":
        guard let value = arguments["value"] as? String,
          let level = arguments["level"] as? String,
          let protection = Self.keychainAccessibilityNames.first(where: { $0.value == level })?.key
        else {
          result(FlutterMethodNotImplemented)
          return
        }
        result(Int(Self.writeLegacyItem(key: key, service: service, value: value, protection: protection)))
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  /// Adds an item the way plugin versions prior to 0.3.0 did: under a `SecAccessControl`
  /// envelope with no flags, instead of `kSecAttrAccessible`. Returns the OSStatus.
  private static func writeLegacyItem(key: String, service: String, value: String, protection: String) -> OSStatus {
    guard let accessControl = SecAccessControlCreateWithFlags(nil, protection as CFString, [], nil) else {
      return errSecParam
    }
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrAccount: key,
      kSecAttrService: service,
      kSecAttrAccessControl: accessControl,
      kSecValueData: Data(value.utf8),
    ]
    return SecItemAdd(query as CFDictionary, nil)
  }

  /// The level of every item stored for `key` in `service` with the given synchronizable
  /// state, named as `KeychainAccessibility` names them. Empty when there is none.
  private static func accessibilityLevels(key: String, service: String, synchronizable: Bool) -> [String] {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrAccount: key,
      kSecAttrService: service,
      kSecAttrSynchronizable: synchronizable,
      kSecMatchLimit: kSecMatchLimitAll,
      kSecReturnAttributes: true,
    ]

    var ref: AnyObject?
    guard SecItemCopyMatching(query as CFDictionary, &ref) == errSecSuccess,
      let items = ref as? [[CFString: Any]]
    else { return [] }

    return items.map { item in
      let level = item[kSecAttrAccessible] as? String
      return keychainAccessibilityNames[level ?? ""] ?? "unknown(\(level ?? "nil"))"
    }
  }

  private static let keychainAccessibilityNames: [String: String] = [
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String: "passcode",
    kSecAttrAccessibleWhenUnlocked as String: "unlocked",
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String: "unlocked_this_device",
    kSecAttrAccessibleAfterFirstUnlock as String: "first_unlock",
    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String: "first_unlock_this_device",
  ]
}
