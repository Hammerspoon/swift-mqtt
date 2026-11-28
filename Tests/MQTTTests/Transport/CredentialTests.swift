import Foundation
import Security
import Testing
@testable import MQTT

/// A PKCS#12 archive holding a self-signed test certificate and its private key, protected by the
/// passphrase "hammerspoon"
private let pkcs12Base64 = """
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
+AICCAA=
"""

private let pkcs12 = Data(base64Encoded: pkcs12Base64, options: .ignoreUnknownCharacters)!

struct CredentialTests {
    @Test("A credential can be made from a PKCS#12 archive")
    func testPKCS12() throws {
        let credential = try TLSOptions.Credential.create(from: pkcs12, passwd: "hammerspoon")
        #expect(credential.identity != nil)
    }

    @Test("A PKCS#12 archive with the wrong passphrase is rejected")
    func testWrongPassphrase() {
        #expect(throws: MQTTError.self) {
            try TLSOptions.Credential.create(from: pkcs12, passwd: "wrong")
        }
    }

    @Test("A credential can be made from an identity")
    func testIdentity() throws {
        let options: [String: Any] = [kSecImportExportPassphrase as String: "hammerspoon", kSecImportToMemoryOnly as String: true]
        var items: CFArray?
        #expect(SecPKCS12Import(pkcs12 as CFData, options as CFDictionary, &items) == errSecSuccess)
        let item = try #require((items as? [[String: Any]])?.first?[kSecImportItemIdentity as String])
        let identity = item as! SecIdentity
        #expect(TLSOptions.Credential.create(identity: identity).identity != nil)
    }
}
