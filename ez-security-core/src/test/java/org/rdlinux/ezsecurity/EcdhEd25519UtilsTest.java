package org.rdlinux.ezsecurity;

import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.shiro.utils.EcdhEd25519Utils;

public class EcdhEd25519UtilsTest {
    @Test
    public void test() {
        StringKeyPair stringKeyPair = EcdhEd25519Utils.genStringKeyPair();
        System.out.println("公钥:" + stringKeyPair.getPublicKey());
        System.out.println("私钥:" + stringKeyPair.getPrivateKey());
        String data = "hello word hello word hello word hello word hello word hello word hello word hello word ";
        String signature = EcdhEd25519Utils.signature(stringKeyPair.getPrivateKey(), data);
        System.out.println("签名值:" + signature);
        boolean b = EcdhEd25519Utils.verifySignature(stringKeyPair.getPublicKey(), signature, data);
        System.out.println("签名有效:" + b);
    }
}
