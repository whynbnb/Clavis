import XCTest
import CryptoKit
@testable import Clavis

final class PEMKeyParserTests: XCTestCase {
    func testRejectsOversizedKeyInput() {
        let oversized = String(repeating: "A", count: OpenSSHKeyParser.maxEncodedKeySize + 1)
        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: oversized)) { error in
            XCTAssertEqual(error.localizedDescription, "无法导入密钥：\(L10n.t("密钥文件过大。"))")
        }
        XCTAssertThrowsError(try PEMKeyParser.parse(pem: oversized)) { error in
            XCTAssertEqual(error.localizedDescription, "无法导入密钥：\(L10n.t("密钥文件过大。"))")
        }
        let cert = Data(repeating: 0x41, count: OpenSSHKeyParser.maxEncodedKeySize + 1)
        XCTAssertThrowsError(try SSHCertificateParser.parse(blob: cert)) { error in
            XCTAssertEqual(error.localizedDescription, "无法导入密钥：\(L10n.t("证书文件过大。"))")
        }
    }

    private let rsaPlain = """
    -----BEGIN RSA PRIVATE KEY-----
    MIIEpQIBAAKCAQEAul2UNxR7t+d8OSmyu54owuXJngd0WswXL5SBOgU5MUAWJVeG
    dXgKJJ2EBQPcRZHan01yYIwK6o6c6Mr9xz2U/bHC5Ku2ZAi5JEF/jNi7oFJIhhXH
    2Yex95If/03XCayt67pq0PQ0//fkmr/1kNIJoar4qSiXDMiZiWf/eAxyGZrUDryP
    GYt16/LHqSJKnemcbSFybr+QHIi+buAkoQyUnxXRzWtvZIZ2sIMhIVqegVQPBQ5y
    Pf50qPKEnDozT87cajV7HYWrUc/7xH6m1Bdk559uXhMPHSILiXC/ssr1X+rCQUeV
    H7F8jPt7vugXgy4EUnDqBUh71vu6n4HCBClBkQIDAQABAoIBAQCdkVUpJKZdnNhI
    tFqrilNIRWQrun3D7t6DmfmQhq4OV/Lha5kBZJae0pa2bsckAudm3OIhgwYPvrgn
    ksjyVbzMqijvkcbJ2R4/6yjeerhYGnm69FteLf5oJSHsh3GSem8p6Rk6xd6xtHOR
    607CPPNrvtQyoWDkrA40QLucUll+DxoS8mHTw0knmNYnEw/bmiQEJunJ4ZmqUFiY
    ICVyCTY5h9b9b2nGPu6GQET2glsTq+9tr/LF3QjDkQleV8u5sj29y0DgoIvKvKvd
    Kg/tkPWUpL/2z1eZQ1hSKKpU22VCEnfr5R7nEU1pXHFxwGOLdRRvkkEB1feViwLi
    JOiui67hAoGBAOShPvkbjlc3V++aNiRqsHx6t38HZyKda14mpFLScp6LhuZHU2T2
    L+iMD2iN+lF5zNX1h2YeUhtPDyR3WlhEUte8mBp3xox3gomqp/7OfrjErc57wN0H
    WAzg0NKp7vg5iQYwOUj+b1YhUDT63laZozmFplOofRRP1lSf0hrfPiYVAoGBANCt
    EgIAEme3sO3iUtcxd67KO69ykNwaLLXtb5qKXmEQuwCtkPPZeZ5HkgX1dtI6FgG7
    Zfccw3JX1njPHFUenv68j5HOUFG5MVWPBe717hx/0M9MMHnqa53/yHXgBNR+1u2h
    IjTTQsa1GgaejSSysHvGUe0QHWLfhEZh90nWzyiNAoGBAJ+zClvTJcBCRkh1fbA+
    Xfz1c0tmDmKddywS7eF0Yt/gMmCUHep+FMTpYLH1yo4y+CPUF7n7H/s3ZCpivFa/
    kuZjNBP46lWf/SzQafyQnO/PYmDDDNrXkGeeef9M+EGnXtFVyg30vCx7pJz9R2VS
    eDNr6dyx6nzPr7T41jgzDCRpAoGBAJ5BgxStRUgPUUk3iSfWRjPy/0zRj/a8iwf1
    59vF8EmgzJF5ECM+3TMiiCWowNIyZxotKuk7kSYYY3j/aTdMn7wE+MTVOKih0D5Y
    12EgddJ7RLrRxznOhIswvrBWkpMtFobk2vJA/bWBBxnaCKS6N4nHH76vp/miFcji
    5w3CsRzJAoGAUiaaHxGNCOaVG+ZR/XewawPIfLeDBxuawnxMWgwwI4nDGNj8J6w/
    qKkMZdcqLq0T6DGVXnJ++KquEPzBO5cFnjBOdqDQ0WBCe2pyoocHu7TRfFDAuhC3
    /yM7MqDtXe4Q2iofT0Bs0y5DWb7vtdevBSDN1f3W5kyd3+Svp+G2c/g=
    -----END RSA PRIVATE KEY-----
    """

    private let rsaEncrypted = """
    -----BEGIN RSA PRIVATE KEY-----
    Proc-Type: 4,ENCRYPTED
    DEK-Info: AES-128-CBC,5CA4D60EEC211F3A3074C17E38B7B3DA
    
    7YCw7JqMTlRim2yJd/BLapqahykBmu0Wyf/aJTrOFgDkTtcXEuhOF+ZGwYrEgaOT
    /IMVT6/r9gq2xoZswQnWc+Ypt/1SioiJSifZ3uoQILlOALLPE+o4hZyr9cSiJ579
    zIviggPQiGX8MKMstpCelUN9lNZ5lnE2w7bzT0TTGV74VTnuVJ0c8nv02MY8Ty8g
    /Lfhx0hxxMZ+w9QSOGueWAm0B8duDNxYwGPB8ShuTcI7r3r6uvbA7Y0AtKEKZfl4
    UBMEM8piUlZqYp1gWoBi/ksbA3C344BWB6+vN9V+RajIC4Tb2iTDv/nDlQ1HgMQT
    1Zg9BjqMtuCjhsHhJSeEi4HJWiNQpYjMGzMEMrMf5gcwILXLyZnxjYAvHAdXYh+z
    oRgI0LcXqcwpOhbmlkmO6gem80/W7KGIa5WzGseG9X+i8rtQbwcluBmkW3D72frR
    vAq4t64A0vNe0bpWfiXz3sbl/oc7dwS2w15Ogd7O7XzrDyoHhQ40djK5zEKMdHEu
    inCNUsLyiU4DtLLZtxaXfJj9T1libS+gKtX1Dyz63kLwWElfBxI6XLzPvukizDas
    prGtLMHhrr7kIM5gEWaYtykPLbn0OG3trf9Q4Fpl9fk0PJMooMs3oJlshRx0Pms8
    f81fVuu87KVKLakXy1eN2VmAVk5OwgGoiZhNWQESHGmuZxMHAVZne9ok2ZHn/+YF
    Q/HBqmF1t73yDh901YA0dHPgHGuvXYRfgfAWRJ76EtxeV64aOtCR1SJhOADiwIUH
    yg/WtX3hRoj6UvfyN0XxymJf4YoYm75Vvhil5kMxNxH7plYKIgjjxiw+LOgE+g7L
    AEj5idLzN7pJtenggJDi6tcZ5zPEMhcxjRDd9DNZ9cUNGlO7R+UST6YbbvSi3rfb
    KKVOZVR/FgYst50xO9PMz/h89qqlWGAVQhQkf/5TgRUFtGy8BO7mqH9YhdOO+hcK
    V0wBgoRoiUmzlkQntsZgTJ11C7AuWl1so4x9yEX7vHHuoYwam2+jCaccRzZabVNa
    sFLABWJzUAfnC4EK7tP+Gifo2pIwPRkuggxR6gISap7a7lYPcSilPpFTQy5SPhrv
    jRT5HWMB1nGPM6r77O9wDYKH9Jg5EXKS1+As5oN34EKuXPDNfpLiwbdAnS3uU4Ex
    JqJVmSW3l5g1nR46cVbapXzZcdvAF6SiQbaTN2Y/f1nlMc6+2uGxjhfKBGUY2ZRg
    gQ8obZaDPAadl7AwOQJRBOYOWRFP+/ftjPPFIXPMz2/m5DLzgwHjiB5fz8A2MGDa
    SaoFfbHesLtBBlRiq6tUFiWDBowD/nfvyt/+UjN7AdX6uMLSKjzxg19Uo3paLYgt
    mFpQsMJOVoRa3C/iuuRC7BJjXH2reDLSMHdn9mqYoYAspkknhvr626oblXMu8D4G
    nB4Dvx5JMrnflk3Y4tcFHEsI394atU/nHvpMV5gGS7zWn/07c0tri5TxCaXbdTdp
    GpWgAfHKJ58tFbHs+wP87L4hE0DJz8Vu+DtwqKE5oJ7/k1ThChzPftrkUlAPkmer
    QzvQ1IBffSehLXkmCBMddPtDXo7Djq/uWF2plD93JOPr4zDF3D9vHsj9i/V+GGb5
    -----END RSA PRIVATE KEY-----
    """

    private let p256Plain = """
    -----BEGIN EC PRIVATE KEY-----
    MIIBaAIBAQQg2dn5GLKFJUNsHMWBT1y4817piw8psSphng5C16P5HDiggfowgfcC
    AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
    MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
    vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE
    axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W
    K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8
    YyVRAgEBoUQDQgAEuIKLu19ZzfLt3kt5nkHAE9MRIyvbNP5tHnXmvCP6AZfoR0LP
    Qffiq2nEadfyaA8bizFTJCSqiZn1l0/T5ktsOw==
    -----END EC PRIVATE KEY-----
    """

    private let p384Encrypted = """
    -----BEGIN EC PRIVATE KEY-----
    Proc-Type: 4,ENCRYPTED
    DEK-Info: AES-128-CBC,EAAB13984D2ED9F8F823B5FA091F2D5E
    
    ETTn9CngzIbxtMPogtOrCVsRMsYM04vaLZnrCg/MbxoXX1H4/+qVdZI8elyppIGl
    wH8px9L70emeCku3gCk4ZPwLwnE6IwTVKcQWUYJN7R3QjC7eFRa4TZRV35Ftgq/+
    v5/mz0bc9mkR3tloBIVXoAc0riGEjAQUa2d22ZP22LqdTZaLjPmfCBn45Gr8dDWP
    MhPsDMWlkeIFtPLNkX0NlutQMMF0b3FYsLH6NPUfiye4OupR+MKunqWZgOtPR2HY
    YgZGx9d8eQoNukh7hGPR8gvzzwc0FsQg2+A87Qd+EJSJ6yrLXkKWPfqhTZ997Liv
    lLoqGRIJG9e7+hHpkIDL3Mgrfrf24GlnEnE/RB5P0bNhLXzEEvq77HwMeumyZRYl
    imrkhz4i/Bknw5/TP8Wi1/cc5+ag7qWUX81iFd+0OBq1avwLnnjz320V2LJq6VOs
    VIXPAY/9SW9EBpX8Ai7WtzdTS5JpKxojTQ3LRhlnirkrCbTo0IdG1fCrLDxmbmeR
    bU0PlTsLLWSIQezRyH0f7S+39huDd+EfQEGsfoFk4IuGiskDAgVfTJ99pssJ6gSQ
    rWVFAdjwVefa1B32V+JzgN3EzEZkEtHZ7GTY4aj/NYo6W7e3i6D8YCUAbe1bCagN
    HGJYQZN+ATfI1Ztxp1QcKoli/Jb1FidQzqu6W2RKNt0=
    -----END EC PRIVATE KEY-----
    """

    private let p521Plain = """
    -----BEGIN EC PRIVATE KEY-----
    MIICnAIBAQRBa1GwO202HLE/mvhKH4cBcjH2S10MGZ48gvsdJIljHPszpjXWcCCw
    RJqH+JFigsC5nu8kgjTXP8n/7puaBtSBIqmgggHGMIIBwgIBATBNBgcqhkjOPQEB
    AkIB////////////////////////////////////////////////////////////
    //////////////////////////8wgZ4EQgH/////////////////////////////
    /////////////////////////////////////////////////////////ARBUZU+
    uWGOHJofkpohoLaFQO6i2nJbmbMV87i0iZGO8QnhVhk5Uex+k3sWUsC9O7G/BzVz
    34g9LDTx70Uf1GtQPwADFQDQnogAKRy4U5bMZxc5MoSqoNpkugSBhQQAxoWOBrcE
    BOnNnj7LZiOVtEKcZIE5BT+1Ifgor2BrTT26oUted+/nWSj+HcEnov+o3jNIs8GF
    akKb+X5+McLlvWYBGDkpaniaO8AEXIpftCx9G9mY9URJV5tEaBevvRcnPmYsl+5y
    mV70JkDFULkBP60HYTU8cIaicsJAiL6Udp/RZlACQgH/////////////////////
    //////////////////////pRhoeDvy+Wa3/MAUj3CaXQO7XJuImcR667b7cekThk
    CQIBAaGBiQOBhgAEANjTwfNar/ahrSzt7fo3mvFUuTC+w6oIi+d+G1+5xqFiozLi
    ohtvr/l9Sa9YQpuJISosf/Igbb6zAySKYq9hDXoWAOOnwFAfv6nKVZjWbTRC4Tko
    c6TrrS57nDyshVWNRLKR3HMzEwJ2sIfzXhETShUXwgnEwNN2jKMOMshpGuLqMQVb
    -----END EC PRIVATE KEY-----
    """

    private let rsaPKCS8Plain = """
    -----BEGIN PRIVATE KEY-----
    MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQCsPwVqnrvpkVuJ
    X5xWQPiIcHI/q9koGjTZhqXOXttUnht/e4ZCbddkkZFXCU3+vAy5qy1+zQTexsOn
    WSMYNiMdg3rM7bfQT4VU5DFEZ+0fQhsjtx6eQiWSMejvG6ySCIpZbpBUru1fWFhH
    GeLdBLW8YPdRCUkQI2oXkfbLyp5gKzXc3K43p8UZD629dquQNpaN7dIMEIBXUGab
    Aw0yEfIoEpm62u2zVeiHr7vZighGb0lwAdtpwpzh6K+nNwZDkdNaBzC5Ux2+UrD9
    9rJoE/d5MH8atKfFOoMkt3EEHJNRVpbCQ7RJEr/l09ZLMvmnYQgZurt38S8FVx24
    crNfbwDbAgMBAAECggEAG0fwB68UfC31nZBzJoYr1xBYSBVj06Iy9LEK2eDURFa2
    bD6YSTU0hE06A9sJa2tFaLLgBdFbEB3TJ1JK6K7KaQZGEOcl0eyGZaeu1fLP7798
    pO9//fjkEn+tMRHlB0wq/XcxjPgXyJ4pfTlwYSk5z5hcE42w8MlrKEiKGkUBSKHM
    3jWmPXYTFW1rM+Jp06OCIWlAWgIlahUImJo3mE1KkOUsvkTxJ7im6U6kea72rN2c
    +Y2NL3Mzwh763u886gVy606F9UKJL/+8g8dFTqt89HTjeSCX7G9eqMonRO8boLXZ
    U6bIaaN5zi9yWqTvLre5Ja1RO4lUp0Hc7D9OFlOAIQKBgQDYMm8OHORy8uNydkvO
    QPFgviR6aVwZe9RIDR24uxSj+ORl3kiuLjq60QKsDureeOQ6NlGxnDe4OX5ZoY7f
    t07ZHdMOV1LcY636GZn3za/ERfcJy4NEOsVsdl0i1yYtVO1r18afzuLeXedzZ1bI
    ZlcLRDtTC8xubma1mz0XffvNDwKBgQDL9STPSCKBg5VHk8eUQdIjoxzbQSz3xTpa
    ACnJ/rY0rahkHaO5PT5VBvCYBVVDwJzetaFlj5R7XUY0iDgWJAcSrpqAzCM3U+mP
    cYmWpWu07Yf8gq/utl/mokwZH69ByRNjs7wElYQkkqU+1K91VP5ZoVla/Bx1/qh8
    SRqFWRMndQKBgQDO39uivoTfdYmtAoNhNoWClA+lzuGhRPuJgnt5RBLpIIW08HHN
    slDiaJPM/m1COp3xEf80HA65StKbg9uKOQbK/R3zMB4K45sboZnSJFDXWDeeeM3/
    4Nj/A3f1mbhfUk/pjMz0KGywaVzK8gx5sGwETOMTgUu6NAw2JPjdXOEwgwKBgQCu
    9LkAvmYrJ060ucXoHZY/T7p/Mid620q0zZMLXV27ToQ2bV52llyT34IfRePgXKe0
    O6YZUtMSB+8jPP6vr3QJyJFsjrBe07J0g/Z8raX47BFMwGZepT8avnn8yzsxeWUS
    j6lnXUKfhNQPU663PZN6G3hlHgLkDPFGvAbuAHz3yQKBgQC56kvrQDeUgqjs9Mf/
    /jQLWjGP0Nzdh6aNbFNZ7WKLNkATSmbICrw5IWbM+Yy8XY2J5gsHywJ7Ap0VLqRC
    FMHCwCthZQMRSlIXDG6VThyb/3ujacqgDhJ8yMBdaHzntbV55rUw0p6A0ZZrT22E
    qz3/IyH+JC+AaN0C/4zjike9zg==
    -----END PRIVATE KEY-----
    """

    private let rsaPKCS8Encrypted = """
    -----BEGIN ENCRYPTED PRIVATE KEY-----
    MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIyGmveoG6YlACAggA
    MB0GCWCGSAFlAwQBAgQQnNncS1mWVh94nKCOp40+swSCBNCm3GHwa09l5S4mKuls
    BLWWq9ODZbGSC56HlK8lBIR8NmCyj6EexEW1amnqHW2VIt1iJvYo+HOUA5UCmPTE
    Ht3uKog6kOMnuBh2ds4atX5OLnmFStH1CUUqO/aRxi8UVuBIiX8BfYmQb1RYmeJF
    kGkxjEfPo+06JRbFlCSUjUELB2yvbM7kfO0z6hmykz2EFlQleA44tjqpT10wofII
    m66F45xR8fNgrN4bZwoCW2b7OrUb3plLIx6HMSKWQ6suoe1oRYoXJ3DmDfzFG2b1
    8wrKcbvtDp2Oy3gisflYkOYDeByS7b5MxnL2/Xc0XW+s1skSiQswII0IGs6ACzDX
    4NJ1ZWazorAXQrhSMPx7za3cZbc2Pp82+0LfFz08C7PYp4wSEm9mIcE3RbOxKUcn
    A8xrqazFV8fkIZmvpG8W9dE6ig4zjQyXoLzZcelCl21GYClo/kEl32fVpZE/biGZ
    ondNzLgrFkGV8JnPUX1J2YUXeOlYRDFHDw2YLx23lYQvk47VfvsdRLJIpjb3So82
    YfxagW3T221rsJXBvQmp+iokmvad7hZXDTlXTPXBdIfyjlNdgoGqoYVFnMQTJl+l
    q+3q95y5x4mf8uyQBxAwmWEYwL8bqy0dvQGf/33iDLgmJHNc8BHalyjZoP2OyZOm
    svf8sTadrglZoIPxyF5EEQC3wwknBJr+4AuII2MgX9MpIeqU4rVnQsdGTrIgp4EJ
    vJFNetSc51/JKkFctaU0jPkD4DGAt4a/HDX/P1pN7okTFU+lXxDxPtOclW0g6Lyc
    oPYW4dq326IfsjFHWw9ZCwHV8xs8dcvSWYQJTJbBPypVyBK/ZUDC4V4mjhtkquoE
    r5/7tMDDKQDiytpYqJt9sY5PIU4HLO0R2vvlbRbWKCTMwxYLNeoRcxkaOfoT1sOk
    aLS0CPScddAufgyh3bhxyWfM8fpl8LW9pmnjwbP5Y364Xl0yVJJ5K6x5Mz2yYykX
    t9UCIlfm8iZYhqaMDP6HP4Cs7pA4c59QD0GnYKNcpyw7S6M1yUiudxNxTYU1eG2c
    ImU8k7y3aCZ3ruYAIpcP5uI5BDwwPQn5v8zP4VTv/iLktp7xw7SNWL8pRCq/u7rY
    4Y5cpcJpG/HDYsqarHajlpw0q5K+P1gK2F1Ed9QXs3+7p/96SaX5Hz06Rd+TobR8
    NcxsWawnJ8dVCXqjAbt7NLIEtGpOrElyLVB6zX8viGffWk9V3gCr3hqWfhfT5M8C
    tRGkgnirk8Ve5YeN1Hk4SWKNCpE84Z7dE/Xwp2e1ZjN8pKWGUzAyMFIBQbILRbIG
    cKnEanaKZQdG9GRvCwpibF13dUDt8eRGlRPL0XhVhFKmembpfaATVTAKHWkfKpR/
    C6BmyXa2E5aDhDgrMOn4Wh/H5hvYgUftBtyOfz3V2h+VcGJu91bSwFLK5emThtvS
    imnCh2gXjRGEqLR0lygwewq+9uZAtXV7hJUDb2Cq0oxsO9X3zW6nZv8qJ3U/V5QB
    uQmmBACi/t9DCMu+Ep2Xy3NtSVQZJ/vzUku7auF+oYEYV0FUVKiGNaryP/w2Xxhb
    7wU/VoT9T6y03J1eFeP+YrWPvG3JZilB42OLxKRHM58UjM9RELtoq0RYtsMPHG8M
    kJ1KnFCve3u/6gw4P7z269Awuw==
    -----END ENCRYPTED PRIVATE KEY-----
    """

    private let p256PKCS8Plain = """
    -----BEGIN PRIVATE KEY-----
    MIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAAB
    AAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA
    ///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMV
    AMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg
    9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8A
    AAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgtyvPr9yubMsf
    THOCERq8rnYIe/YvJTl1XLvjmU0HQ0GhRANCAATbAX/8A7qk7Y+yn8hWpf646JXd
    WBadgarM4ebTVySfjACqxN/J2bASPMPY7hCPT7Vwp2nCzaGQenv0Z46uPqCj
    -----END PRIVATE KEY-----
    """

    private let p256PKCS8Encrypted = """
    -----BEGIN ENCRYPTED PRIVATE KEY-----
    MIIBzzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIN8QN4yQJ/MMCAggA
    MB0GCWCGSAFlAwQBAgQQL1AVU7cdLbUQtbVNvB8+QQSCAYBdmxP1GASximmH9n9W
    e5tHvbPnn7XBHVPCXlYDATiLZ1d3UjYSmzLFJVCMF2DlJvPdtuI+8vmesAl7hnro
    pVmOJybDRj4RFkpiGGSisPyy33MTQoMqm/oaaMpuNMpiuZB7Dc/uaXOBoEQ+rOOj
    a1qiQEBSy9CTEharYH4mQHy19NHv1JbMhRJp3J8TNZkAHLigKJu/AECzVbJWau08
    xNx1g6+uCpATR0519VG5iidkrAHDU48+qTbkFV4r8EIqK4j7no+lAXdz53A/hLuL
    8vm6FqoqSWoChVa8A0d/H+BTcEnYxsfno5RSVDhcPMOjgN3Pozd/c83VQT9izxFm
    it8g6uxd0DxKvVihcUOMhalCFKm66Bc51IJibsjgpeCdAxLUnZNXsIIfNastF93V
    ai/eb+3n3FkM3F5TDu+pn+2hClUFU2WPMkyoDOxBj+/5FyCsH0l4t0gTtTikzi6T
    d69e+NFQIz+FMMW6oNl09Gs9d0kMggh0IYO6o1TY5xnz3wc=
    -----END ENCRYPTED PRIVATE KEY-----
    """

    private let p256PBES2SHA256 = """
    -----BEGIN ENCRYPTED PRIVATE KEY-----
    MIIB5TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQAAECAwQFBgcICQoL
    DA0ODwICJxAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEBAREhMUFRYXGBka
    GxwdHh8EggGACW6XzD+ShOqnkaI/n5qjYT8tmKM7Yd+A7fpgBJRIu1xuVAWAqRiW
    4EBfJP2pFuT+cMMLEHt6eg3uq+lqJ0Ofe2MMzKrZ+Dg265+KLl1TFrHnwDV2/F3Q
    X/km6q/1QMRcZmITKuqiz8htw9hIjoGFRRDtZSVyvu0s84kaN732wARfJaS98JJW
    c9EsS2X88JRXsdmiHYh5S7GIH1s+jtxbR60X7eN9r7IG6pi6ztnyUK9OMS+w/ngN
    2Y7atMRnjCUUDND/U1PT7PYOjjQRKSLN9XRYXK2a3Z63LzUUM6sriDJnfeAsua2D
    mwJzOmaEXkPNy5YviGNxDHgST1S+bdhW7Jq0kUc356/pWKl9DV/lGwHkxDCp+MJK
    PjJVYqGESvgixqbqIC1eLA8vqMhoaVqIy2pRaZAkxSTr4v2fl+yRyIS07jJe6IP3
    ZjCSSiMXU6WHDQCfix/1HpaTS3GMs+YpNWfkwY9CuIVElZg6xlAUEbEgQX7vQlju
    5c8zwwKq5VaL
    -----END ENCRYPTED PRIVATE KEY-----
    """

    private let passphrase = "clavis-test-pass"

    private var fixtures: [(String, String, KeyKind, String, Bool)] {
        [
        ("rsa_plain", rsaPlain, .softwareRSA, "SHA256:AERiR6xA0GJ/nbrER2/gJ2pdl2rBAIFElDUedvpX/3Q", false),
        ("rsa_enc", rsaEncrypted, .softwareRSA, "SHA256:FwEOI6xu9liLrqzl1PTbnRnDu0jUWzZo5MHqfPYeES8", true),
        ("p256_plain", p256Plain, .softwareP256, "SHA256:KXOZVVXwU4Pf5vMXjVC4us7xZCWz7tyKWtwUX48ghpY", false),
        ("p384_enc", p384Encrypted, .softwareP384, "SHA256:oCGs37rN7DTExasDFRDZZG1YVdRmBM6e6HS+O3uoYmw", true),
        ("p521_plain", p521Plain, .softwareP521, "SHA256:H/y5mSF2cMoVW4K5eytib+rBMyZjRcg+/ESzm8GLZQA", false),
        ("rsa_pkcs8_plain", rsaPKCS8Plain, .softwareRSA, "SHA256:TYRprGMGmxXQIUnzNVU2jjISVyjv/roUOWgKZfiC/QU", false),
        ("rsa_pkcs8_enc", rsaPKCS8Encrypted, .softwareRSA, "SHA256:fMhuKj4f7n5/Ht1pEwG3xfvF/CibkJrxuhTr/yd+pmo", true),
        ("p256_pkcs8_plain", p256PKCS8Plain, .softwareP256, "SHA256:34Ltix7nSJB8evMF/zUC3LDi/ULjswoPfp/4OCj8r1k", false),
        ("p256_pkcs8_enc", p256PKCS8Encrypted, .softwareP256, "SHA256:zzd8SNPGvaviIc+GYqc+SR1Q2kzmIlgrfMlaVJ6y6K8", true),
        ("p256_pbes2_sha256", p256PBES2SHA256, .softwareP256, "SHA256:34Ltix7nSJB8evMF/zUC3LDi/ULjswoPfp/4OCj8r1k", true),
        ]
    }

    func testImportsLegacyAndPKCS8Fixtures() throws {
        for (name, pem, kind, fingerprint, encrypted) in fixtures {
            let parsed = try OpenSSHKeyParser.parse(
                pem: pem,
                passphrase: encrypted ? passphrase : nil
            )
            XCTAssertEqual(parsed.kind, kind, name)
            XCTAssertEqual(
                SSHKeyFormat.fingerprint(parsed.publicKeyBlob),
                fingerprint,
                name
            )
            XCTAssertFalse(parsed.secret.data.isEmpty, name)
            XCTAssertEqual(
                parsed.suggestedName,
                OpenSSHKeyParser.suggestName(comment: "", type: typeLabel(kind: kind, blob: parsed.publicKeyBlob)),
                name
            )
        }
    }

    func testEncryptedFixturesRequireCorrectPassphrase() throws {
        for (name, pem, _, _, encrypted) in fixtures where encrypted {
            XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: pem), name) { error in
                XCTAssertEqual(
                    error.localizedDescription,
                    L10n.t("无法导入密钥：%@", L10n.t("此私钥已加密，请输入口令。")),
                    name
                )
            }
            XCTAssertThrowsError(
                try OpenSSHKeyParser.parse(pem: pem, passphrase: "wrong-passphrase"),
                name
            ) { error in
                XCTAssertEqual(
                    error.localizedDescription,
                    L10n.t("无法导入密钥：%@", L10n.t("口令不正确，或私钥数据已损坏。")),
                    name
                )
            }
        }
    }

    func testRejectsPKCS8ECWithoutCurveParameters() throws {
        let malformed = derSequence(
            derInteger(0),
            derSequence(derOID([1, 2, 840, 10045, 2, 1])),
            derOctetString(derOctetString(Data(repeating: 0, count: 32)))
        )
        let pem = pemBlock(label: "PRIVATE KEY", der: malformed)
        XCTAssertThrowsError(try PEMKeyParser.parse(pem: pem))
    }

    func testImportsEd25519PKCS8() throws {
        let seed = Data((0..<32).map { UInt8($0) })
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let privateKeyInfo = derSequence(
            derInteger(0),
            derSequence(derOID([1, 3, 101, 112])),
            derOctetString(derOctetString(seed))
        )
        let pem = pemBlock(label: "PRIVATE KEY", der: privateKeyInfo)
        let parsed = try OpenSSHKeyParser.parse(pem: pem)
        XCTAssertEqual(parsed.kind, .softwareEd25519)
        XCTAssertEqual(parsed.secret.data, seed)
        XCTAssertEqual(
            parsed.publicKeyBlob,
            SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        )
        XCTAssertEqual(parsed.suggestedName, OpenSSHKeyParser.suggestName(comment: "", type: "Ed25519"))
    }

    func testImportsRawEd25519PKCS8SeedStartingWithOctetStringTag() throws {
        var seed = Data(repeating: 0x11, count: 32)
        seed[0] = 0x04
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let privateKeyInfo = derSequence(
            derInteger(0),
            derSequence(derOID([1, 3, 101, 112])),
            derOctetString(seed)
        )
        let pem = pemBlock(label: "PRIVATE KEY", der: privateKeyInfo)
        let parsed = try OpenSSHKeyParser.parse(pem: pem)
        XCTAssertEqual(parsed.kind, .softwareEd25519)
        XCTAssertEqual(parsed.secret.data, seed)
        XCTAssertEqual(
            parsed.publicKeyBlob,
            SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        )
    }

    func testImportsEncryptedPKCS8WithAESGCM() throws {
        let seed = Data((0..<32).map { UInt8(0x80 + $0) })
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let privateKeyInfo = derSequence(
            derInteger(0),
            derSequence(derOID([1, 3, 101, 112])),
            derOctetString(derOctetString(seed))
        )
        let salt = Data(repeating: 0x42, count: 16)
        let iterations = 1000
        let key = try PBKDF2.deriveKey(
            password: passphrase,
            salt: salt,
            iterations: iterations
        )
        let nonceData = Data(repeating: 0x24, count: 12)
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let sealed = try AES.GCM.seal(privateKeyInfo, using: key, nonce: nonce)
        let combined = try XCTUnwrap(sealed.combined)
        let ciphertextAndTag = combined.dropFirst(12)
        let pbes2Params = derSequence(
            derSequence(
                derOID([1, 2, 840, 113549, 1, 5, 12]),
                derSequence(
                    derOctetString(salt),
                    derInteger(iterations),
                    derSequence(derOID([1, 2, 840, 113549, 2, 9]))
                )
            ),
            derSequence(
                derOID([2, 16, 840, 1, 101, 3, 4, 1, 46]),
                derSequence(derOctetString(nonceData), derInteger(16))
            )
        )
        let encrypted = derSequence(
            derSequence(derOID([1, 2, 840, 113549, 1, 5, 13]), pbes2Params),
            derOctetString(Data(ciphertextAndTag))
        )
        let pem = pemBlock(label: "ENCRYPTED PRIVATE KEY", der: encrypted)
        let parsed = try OpenSSHKeyParser.parse(pem: pem, passphrase: passphrase)
        XCTAssertEqual(parsed.kind, .softwareEd25519)
        XCTAssertEqual(parsed.secret.data, seed)
        XCTAssertEqual(
            parsed.publicKeyBlob,
            SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        )
        XCTAssertThrowsError(
            try OpenSSHKeyParser.parse(pem: pem, passphrase: "wrong-passphrase")
        )
    }

    func testParsedPEMKeysExportToOpenSSHAndVerifyWithSSHKeygen() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisPEMTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        for (name, pem, _, _, encrypted) in fixtures.prefix(5) {
            let parsed = try OpenSSHKeyParser.parse(
                pem: pem,
                passphrase: encrypted ? passphrase : nil
            )
            let exported = try OpenSSHKeyExporter.pem(
                kind: parsed.kind,
                publicKeyBlob: parsed.publicKeyBlob,
                secret: parsed.secret.data,
                comment: "pem-test"
            )
            let url = directory.appendingPathComponent(name)
            try Data(exported.utf8).write(to: url)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            let result = try run("/usr/bin/ssh-keygen", ["-y", "-f", url.path])
            XCTAssertEqual(result.exitCode, 0, "\(name): \(result.stderr)")
            XCTAssertTrue(
                result.stdout.contains(parsed.publicKeyBlob.base64EncodedString()),
                name
            )
        }
    }

    // MARK: - Helpers

    private func typeLabel(kind: KeyKind, blob: Data) -> String {
        switch kind {
        case .softwareEd25519: return "Ed25519"
        case .softwareP256: return "ECDSA P-256"
        case .softwareP384: return "ECDSA P-384"
        case .softwareP521: return "ECDSA P-521"
        case .softwareRSA:
            return "RSA-\(SSHKeyFormat.rsaModulusBits(blob) ?? 0)"
        default: return kind.algorithm.displayName
        }
    }

    private struct ProcessResult {
        let exitCode: Int32
        let stdout: String
        let stderr: String
    }

    private func run(_ executable: String, _ arguments: [String]) throws -> ProcessResult {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            throw XCTSkip("\(executable) is not available")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let outputPipe = Pipe()
        let errorPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = errorPipe
        try process.run()
        process.waitUntilExit()
        let stdout = String(data: outputPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let stderr = String(data: errorPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return ProcessResult(exitCode: process.terminationStatus, stdout: stdout, stderr: stderr)
    }

    private func pemBlock(label: String, der: Data) -> String {
        let base64 = der.base64EncodedString()
        var lines: [String] = []
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 64, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        return "-----BEGIN \(label)-----\n" + lines.joined(separator: "\n") + "\n-----END \(label)-----\n"
    }

    private func derLength(_ length: Int) -> Data {
        if length < 0x80 { return Data([UInt8(length)]) }
        var value = length
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.insert(UInt8(value & 0xff), at: 0)
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private func derTLV(_ tag: UInt8, _ content: Data) -> Data {
        var data = Data([tag])
        data.append(derLength(content.count))
        data.append(content)
        return data
    }

    private func derInteger(_ value: Int) -> Data {
        var bytes = withUnsafeBytes(of: value.bigEndian) { Array($0) }
        while bytes.count > 1, bytes.first == 0 { bytes.removeFirst() }
        if let first = bytes.first, first & 0x80 != 0 { bytes.insert(0, at: 0) }
        return derTLV(0x02, Data(bytes))
    }

    private func derOctetString(_ content: Data) -> Data {
        derTLV(0x04, content)
    }

    private func derSequence(_ children: Data...) -> Data {
        derTLV(0x30, children.reduce(Data(), +))
    }

    private func derOID(_ arcs: [Int]) -> Data {
        var bytes: [UInt8] = [UInt8(arcs[0] * 40 + arcs[1])]
        for arc in arcs.dropFirst(2) {
            var value = arc
            var encoded: [UInt8] = [UInt8(value & 0x7f)]
            value >>= 7
            while value > 0 {
                encoded.append(UInt8((value & 0x7f) | 0x80))
                value >>= 7
            }
            bytes.append(contentsOf: encoded.reversed())
        }
        return derTLV(0x06, Data(bytes))
    }
}
