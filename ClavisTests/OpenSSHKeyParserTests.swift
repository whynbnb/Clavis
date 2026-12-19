import XCTest
import Security
import CryptoKit
@testable import Clavis

final class OpenSSHKeyParserTests: XCTestCase {
    private let ed25519PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACAONiIUV/1m1z43epKFWsLOX3wdtKnSQ7Zxy4IuFPI8XgAAAJhMbFfiTGxX
    4gAAAAtzc2gtZWQyNTUxOQAAACAONiIUV/1m1z43epKFWsLOX3wdtKnSQ7Zxy4IuFPI8Xg
    AAAEBkFZP0V+YDT73dIFxampWIBCkTWJdut5DqKY3aMdbA5g42IhRX/WbXPjd6koVaws5f
    fB20qdJDtnHLgi4U8jxeAAAADmZpeHR1cmVAY2xhdmlzAQIDBAUGBw==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
    1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRTSuv55a9dUhfD6FTBErRjx5wLBqWH
    3DCX/iFITMwk9Byxk4O9lZn9tkFB5HujWNhH/4xtAGKVAdsGYW5LwnPPAAAAsNivGjjYrx
    o4AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFNK6/nlr11SF8Po
    VMEStGPHnAsGpYfcMJf+IUhMzCT0HLGTg72Vmf22QUHke6NY2Ef/jG0AYpUB2wZhbkvCc8
    8AAAAhAKMYaVEQbZ7f9NZkVwYMISBW0IDBaafrgt/jHrnjjsgSAAAAE2ZpeHR1cmUtcDI1
    NkBjbGF2aXMBAgME
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaP384PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
    1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSCPASyAjbXqHr9A8oEHQhbbABwOxEs
    //+1i7nki6AMF+kB3887NRbc2z5rWMSBLRPKYHvszkZIQOL7s1x6uB8HDtgWrn+hjLmu8J
    fHEjdIpgVDY2+JUf41HkmCgraiwTIAAADgrekqCq3pKgoAAAATZWNkc2Etc2hhMi1uaXN0
    cDM4NAAAAAhuaXN0cDM4NAAAAGEEgjwEsgI216h6/QPKBB0IW2wAcDsRLP//tYu55IugDB
    fpAd/POzUW3Ns+a1jEgS0TymB77M5GSEDi+7NcergfBw7YFq5/oYy5rvCXxxI3SKYFQ2Nv
    iVH+NR5JgoK2osEyAAAAMQDJ84TH8Lmai9TkDAwpxHOTwPkzahrsojukV2Nn+EW7zZfGjb
    NbIK63wVJDre50j/UAAAATZml4dHVyZS1wMzg0QGNsYXZpcwECAwQ=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaP521PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
    1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQBA0JO9UX/tYX7Fp9aBa7btEGahw+K
    cSBF7hccZVr6v5oYB35f4gTTizitzHn+8CnZ30VEoIpnVXD27dZHW/HLGLYBF+iZ2q6Mgl
    5UQDo8Ghr/LwYX4Upnvb3z6RO/91RGRGDqIIaFVmx4mw+rlNK24aqn6S1v6o+IU3yWRdN4
    VbXLuhwAAAEYxbV/TMW1f0wAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
    AAAIUEAQNCTvVF/7WF+xafWgWu27RBmocPinEgRe4XHGVa+r+aGAd+X+IE04s4rcx5/vAp
    2d9FRKCKZ1Vw9u3WR1vxyxi2ARfomdqujIJeVEA6PBoa/y8GF+FKZ7298+kTv/dURkRg6i
    CGhVZseJsPq5TStuGqp+ktb+qPiFN8lkXTeFW1y7ocAAAAQgFJDxmZA+Q/W2vaxnMdJGGH
    XYE9fbAloYdib4IY+XRRKzPB1elUYWuCSF1cgqGzNnftbCGAbMhi4/f0e1j7/HvZiAAAAB
    NmaXh0dXJlLXA1MjFAY2xhdmlzAQIDBAUGBw==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let rsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
    NhAAAAAwEAAQAAAYEA2S3i/zisTSJfD+e/0wVG5152vve1dWUEzUmGNR2BOs4VLL/6Qtvn
    0ZHs/ZzkQd9sP9xKD02lZ7ptAJccPOEsmWUEOdPoraeitv1aWUeG+d57qEXTQupeB5yow1
    wxuRDNRuWahiY94GlubgsN2vwc22ctbWPrh7Cw2IDioHMQwskZidoQmT2ZNKWtDu77mWzt
    MNiXohdQ/L0xsH8iaQfC6nWjZIQvk1nLi3MdAfSbIqfKZWdI9YHHSvz/2eCQQ2uNmJNaa9
    y1vG49JbJiITgKiXVcUMnvLsT2qgfNSx1eKbsHdrLHevSpS7vZye9haLmjxG88gTuJYuam
    EMWWmDwK03uU+6sVMcAsJnRpWHQaQ8PuFmOd+dR7qebKohH4LfjTVHTy4FxHHRJyCPulyZ
    WEB7ZbdZDT7tpF0SfmYWdWv2fDTjwVo80sS5/76j8ajeC9yh7hL8HZEwik/BjkhDBiADDx
    9gpYuPZm0aHMls+PNWhi0VvtJSssX9fjt1uPRvz5AAAFiHkoK6t5KCurAAAAB3NzaC1yc2
    EAAAGBANkt4v84rE0iXw/nv9MFRudedr73tXVlBM1JhjUdgTrOFSy/+kLb59GR7P2c5EHf
    bD/cSg9NpWe6bQCXHDzhLJllBDnT6K2norb9WllHhvnee6hF00LqXgecqMNcMbkQzUblmo
    YmPeBpbm4LDdr8HNtnLW1j64ewsNiA4qBzEMLJGYnaEJk9mTSlrQ7u+5ls7TDYl6IXUPy9
    MbB/ImkHwup1o2SEL5NZy4tzHQH0myKnymVnSPWBx0r8/9ngkENrjZiTWmvctbxuPSWyYi
    E4Col1XFDJ7y7E9qoHzUsdXim7B3ayx3r0qUu72cnvYWi5o8RvPIE7iWLmphDFlpg8CtN7
    lPurFTHALCZ0aVh0GkPD7hZjnfnUe6nmyqIR+C3401R08uBcRx0Scgj7pcmVhAe2W3WQ0+
    7aRdEn5mFnVr9nw048FaPNLEuf++o/Go3gvcoe4S/B2RMIpPwY5IQwYgAw8fYKWLj2ZtGh
    zJbPjzVoYtFb7SUrLF/X47dbj0b8+QAAAAMBAAEAAAGAGbqJ7dp07x5nTKcT3pf9cmOKhc
    0qviGdlARl1d0M9j5727VSnKEYsYcsIE956yPg2x/p1i5IriUzzKIaQkwa0IFbIs6r/gai
    DDOvhGwo3WkyFRlQkdjaEuTISXyel2IaL4/74nCdW/yhjH/awFqlwIhUpWT0/jo8eSmrr3
    5yOeFBGUewN7dIcyg9fEtrmx2AbAz8ycMhYQ+410P4e6Djwor1NG9Eg5xbtMWKZjToPA7M
    t36o8gzR41xdox4reRFAmRfGiyHPPfaXQLqaYmiAwoABzuzXw6SfMu47GibFzLzfDFMNL2
    PZZXKLfdzDqbdemWd01OOi4t/ujqql6Qxp3m0EaKt1Z7D1NrFlt3XRnvFaFw6UOsiUKGDz
    vMFpN7n6G1hwspKlLfTor3UOih6NB261YCCDp2MpXkx1NneyxhlnZD2IdPCHBP6UDS4p93
    hX1O0ZphIKhwADGFnqCx560aSywM9v5M234/K4I9GtN5ybiS/TFgTpNpbN+hcPEN4BAAAA
    wEJD4oEYW4w+Mwexu0YQyuonVfXymbvls0BJFLX4JENA/awFxu4nuxdP1oRbgM3G/BxHqr
    v1a8tLbykQyXYHszR5eKVDRtRiFNrYtpgAdBkgmI+cDMADILeOvEQEcfmfT2L6RS6qjhGe
    JyzHs5B9f4TvjIM1DFLRlQvq6Q8/F2zjV//OwXwx4293SUk8CPksMr30PYoiEwA/f9iVzp
    PfDEQIqqJcSJOlGOH5UO+wQV9tF2ZudIog2uZaeL4fUAlrbwAAAMEA/EjCGgl4GN9QowKl
    LOGhv5yVRij+HKChqhksWVtxV/SBvo1uydWJsFETO9Q1qajwp0G2wtEz3G2unfdjXoO8J7
    SFq26twlTzu0tt4bOl7lq2shxJnicwnMX2GjDgDqx8iIyo/b7hnPkBt3rWNk/5nzwyEon0
    lewwwLY/iG7Os67JRuZFOoLETaOeBuoYiY3wJay0837KNhCiQiwmo/Oyub13W/dJKb8yxi
    fkdkWLB8X4cc83qwhINFePbh5ez+TJAAAAwQDcYMO/ai1sf9klHV5a/Dk1ccK5ba3sJQeY
    OAZbE5Er5pQwGOYhU5cOsQrccNl/IU64Nq5a0okDBDIvoiEqm5c/y7bkFwKy3naM+E0TdA
    3UUuSNAsUUbeN8RowRAgB57wglYJJTZzKSGXvH4jZYaZMt7STPHW7ZCPaMn/YmOpFZy8mz
    0V9uZuVeva8kBHNjmrTv21Y0OhHcwM+sLML8UAI6/hVCjwPQL0RYJoyC3qfxsiN9HUCPon
    R5lH1oETtIXrEAAAASZml4dHVyZS1yc2FAY2xhdmlzAQ==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let encryptedEd25519PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDY53uVEE
    hagyWeQ+QERYkAAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIHMY5qfFauv5WDIm
    qdU+msEYKtNz8Ybwtimdyt96dHgtAAAAoHpbMfEpMHA9sI62qDmZbMIWjkA/AJcfwocwY+
    KcNKCWDJck6BpzcS16SIdXbEDVDaGNXj2Ii/L+CGUXYV+n2ulYDINKEPBfHTSNWjCBiKwD
    f2WQbeizhBbLINSlh6IDmKcqzbNldRnCc3DE19NQhf45DGcIajhOFDf8z1vGGfII189jYF
    Fbbze58ey2+g7ksIFcUFq/d6jZJRl+LuG7qO8=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let encryptedP384PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDo3CU6TG
    8QrRFAdXYQDKzoAAAABAAAAAEAAACIAAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlz
    dHAzODQAAABhBNWebyS6CRIE6z42tk4UC2Ul5IIUN+yu9LbHXFQs1gE6zpyXQirzGcN5Uu
    YVTYMy2AP/FB4slxWzA8Ov6MUoU6IvhdqKakGiNwRItJuOfr6awfjUCvwR2ueUMTgB1QNX
    6wAAAOCZpD2bXnWHWIPdiaWM+W/ucHfXhLg9UpcODWVs+oy5ZXcv9I7QFiBuLORN5R32Iv
    ClOhnPRW7alqoEtssnMJzFpXHBFIWPGuWuFvBZZ1GyQBg2amEcvzQXqjbZa9/B0kGA95Tn
    gh1zrXznMnQn/OIOWhNz4jNAtN7SlmngLDYG4hSh4pbasS/ruu4qaSRyeMCfujFi7pGWzg
    AZj6QU5hwUeuNcarnpMSMvL3xkTu1xr8kVsj3xqv070Mq3lX6QD6e5KGEfnnmdbCafoB2r
    j4i/6wJYohZnUFmCotQgZk/9yQ==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let encryptedRSAPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBwMSRrlz
    NlLZxpi0Gm463DAAAABAAAAAEAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQDkaGxwBkjU
    oZnoNzpqlRI9kw6ZgNGcZ//RgFqwJTTr18nu+lAJSA55sURamNmoaAwMjVRaG0Y/64k5s0
    BgodxGZxVl37ExZiBhbb26q/a18a9aft+LGPH+NUMRoj/5ngZsEs71uWidqJrHtbaPDkfp
    zYPmmgycYstmHAynX3uBCf1d1NXlvegSa2aFcOvfuR97d6hDl+9J3MirGvbyIRlAC8Q+Vt
    bwXxQhYExSGquJNm6VBGdlu+x+2B/sqlrZNbRGqe4mrdsiNQ6Er/1Wy/SUVi46ozcdHeeO
    SfdRBV1Dgryi1DFg8LbJdn0lvK2Xaeu318/Zt7zHybfw++mtn0WJAAAD0Dl9jXNr7rSmB3
    tBwzl8bk3YKx/q4aflTY6Vee5nHjrQZ8SWmxN7OsNhcdXe6DX8Qd0aiqYNMA3z8PFIyPPt
    UmYd9sL9rq5Nk0+kMecIisOhSaOt8zubNXThQ02A1JGWc4Tc3025xwP7F6N9aZtZrLbOtk
    v/ILwOcRDOB1tw1FxSOrZ8+YJLnyWHUbV8EuWj7UMVR5v96moesKiFgzOpsAGM8uu36cW7
    qeEmNGUnssgjfVkdYI3myxmomxF6+mfPj4EIZw0dFUpX+AuiybpNq/2wxd89Ard8C+9Sy8
    XpmlNiEEcHSKHnI9vBKhNJHgKFXgFvdmii+/1rP8e/1TuSof+cH9zUHBcxNrTUaAaAWekE
    ry3fdQO3hUKikJ7an0s+ctHr4OixHBO1oc+L5xY4AKslyQUKc1NzBTS1ATHZkCm3FyLzPt
    q3VxD4qhH3LKSpCRz2Opy0ys+JphkLaOArnyCKOvq76osc6IjkBzGdoqA4NDAmIb/i8mzG
    U514RfMqFVrl+IEZmxAuyw6J3xnH89X098hoMlUAZSlqlX8TteaxN+7Vxi73LL+dVXk21b
    mfODmjmVVqhJRYRODlVbx5E3aKKYY1JK2Bwma8pwqJFynjs2/H/jmKD/abThcbFrHwG1oz
    bikgp4RFE8Gy2y7i7SLdAPDN1YMaXJJhy98GZhfz4uvuvMSlD8Z8S8XIME3RAiBUN1Mvrh
    GSMMAyk6SsS5ex+uF2gm43t2tcCJdni0c3Egg8NRWeM1phHGh7GRCFaPP1FUcejh2Nggyi
    AWjl4RhXG/l45Z+P21hIEZvMZHwmwfIcYhWEcYrNf7skEhBcqm3Jho/BW9E0M+hfCM1JGq
    k9EUecsJ8oLNkSgCEjT4D2C+omShwr7tq0qEOVvr5fXiwQhSjVXqZAP3Qj00SFZXB2wQN+
    1tCjgdLYVeOoCssSmVwyG2ges0xFD4dpMZpC5qk55+AJfu2rKTW9a7S6YfzD+41IdZ2X9S
    QHKY6GdYqkDSMnKsOPBgXzT7lkZZ92ejKhPGcssbrnqr/3HGaWFo89jOwGJ0qGQ/1F+iFW
    vdeiVXNRSq5zJjppz+AERW25WDM9uqp/Hvrl2E4ubwvKTZ01gL0rkApu6OvEn0lyRazkE0
    biSlOCOGDCAstFJQ7lDAFFH6IHQz4HJwFdGLZQpBDfH6Xo5j/WNHrv6ug6JGLeZBJVrp67
    9IMgIAJrX/hkvGSwaR6rJmuY/th9BnXq2RwNgYm9RGsS9k83vJGiYffd62LxNodOpfVrUD
    hIm/IKl/3gcTTkNfBY1GqQ73rYJZA=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let encryptedCBCPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jYmMAAAAGYmNyeXB0AAAAGAAAABD0aiVPVE
    TkskDR1R56TpZ6AAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIOoGBWLgg67Piqti
    Q0srWqD8XkMYBUqrxfu1+4C2O4izAAAAoIxrjFDS/ZaUQQDFbGh2ow4c24hQMCt0Zv4/yS
    zC+3Y2/1WifLP7ro4+2WKeI3IzUYYWZGouGxHvudACW+sCH5Kx92TTDiM6ssCKjrNB5EKN
    AW4t7kQ/ud6D0lEw2pOUMyzl9CLKUxkZSl9nwmjhKUNSsTvmKYvuHPu1sNEk4BSJ1b37ZE
    adPTeq7fpI3D+2XGUpyOaUTNaRk0bGLGKzttE=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let encryptedGCMPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA
    AAGAAAABCeChaQXL0I63A4xR5ddw1sAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA
    IL7u/cGbi09KRzHo57puJRFXvyUmSS/H7Y0ixnwKrvy9AAAAoMqRHulbNVm2lbHXy/wRCr
    4K5zlAjHrxMosDxpGrNIzT3SpKHusnVI30bEKP1fOTpwpY9f9P875WWRDFqTIyfQq+5kDm
    8Obpy+bVK2fp+Gyp3q7Oh2//dMxMS01wZ1j2uohv5Y4dZXYhnYeGeze6eoBsOmd2o/MAw1
    Bp6SJHu/sdNGkXgg+9A9a9tr7l0LLaz2MjDSbjUpkSTBScC0dUVEsyeyPgW1fw4gU7NGQk
    SALA
    -----END OPENSSH PRIVATE KEY-----
    """

    private var encryptedFixtures: [(String, String, KeyKind, String)] {
        [
        ("encryptedEd25519PEM", encryptedEd25519PEM, .softwareEd25519, "SHA256:4anYGVa8QX5cyzjmBt3u6Q4OGKI9N+rTNamZsT5yJdE"),
        ("encryptedP384PEM", encryptedP384PEM, .softwareP384, "SHA256:tPm9Z4UH577vhUNWgNtnVJIlXCMYNdpRSeWgshHmqeg"),
        ("encryptedRSAPEM", encryptedRSAPEM, .softwareRSA, "SHA256:jqMK/skWRxk7sbZuSdrL2xtqBmBn+FxwBeUs8gumI5Q"),
        ("encryptedCBCPEM", encryptedCBCPEM, .softwareEd25519, "SHA256:JY9dp7e43YklD6Yz7ONEXvUkeVAIFtbLIzKUlKbqQHU"),
        ]
    }

    /// One key re-encrypted by ssh-keygen with every cipher from `ssh -Q cipher`.
    private var allCipherFixtures: [(String, String)] {
        [
        ("3des-cbc", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACDNkZXMtY2JjAAAABmJjcnlwdAAAABgAAAAQtdCDKFKY/c
        j5zzHX3q+BxQAAAAQAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAEu4sKlCRLC5j38P97
        dbwjO0Pu1HKElZCpOwF+qrX+vgAAAJiMXMnUiCuGAtjvfBQCLcmui09WYFvFQOW9MQi3rW
        o///JlBZMaEzXJ9/yzvBqdTv1ns+F9dvtzCk7TuxSpXIcaL09CTE0S+CsR5Gt5CHSxS0oS
        X0/kJHuZh654FKAZfzFHnopfEwoI1ZBekh0LynKE5ysR+DqrsRbUdARkwgDU9I0iwGDXvd
        VoX+eiPyp/fi6hT3IZ2292xA==
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes128-cbc", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczEyOC1jYmMAAAAGYmNyeXB0AAAAGAAAABCYaC3x4a
        wArwauwc1yos7lAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoFVBvLBWeeAdVXmbKYVwD1oA95Dbero50jMyP9
        LfpSEJbeKiwOafR3rR8swSExg+VSndgQJCOMBmrCR40p/NMMZ+iGblK2/iVEbsJJq9rreU
        3l8FEIKji0kyQ1hAf4CN8zKsiczQeJWLhTWN8/o/QgXNO5p087Q0JjjuAwNknjlTeBZzsQ
        sWHrmcM89FpUm67KD0kHYB0UNu1WEIbaXskus=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes192-cbc", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczE5Mi1jYmMAAAAGYmNyeXB0AAAAGAAAABDsNNdfCK
        kChxhhRIgM8P6zAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoFChMlhjCHCD3DL7OZRe+evfJZyMVll6ds+138
        LAJmcVAkXaTy45s9KyakiecVTJsfGBexy3sBAHtPb9QX+2RJ7aA7SUpEoKZC+2NzBGpMob
        N655Wd6nV9pJEux40QCFU8t7xEfB3QEZg4DsV9eaJlnAjLQB+il34vwhEPmxIsB47OYqwH
        uRC23VvyUahJf4kQYt9vzrog3MmSP80V/yQ78=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes256-cbc", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jYmMAAAAGYmNyeXB0AAAAGAAAABBGfl9GJM
        ZJ0e4oRfnafvOGAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoBk6jfCgWPk4dSOABlT6/hREwI36dPHkLBPTXz
        Lwjr+XG8pj9FQyK+ZQ/coZQ450kNAgIGHpnE5W7sh4HuU+BJylE5apUpGNntV11mVLRQE6
        nGh3OqHnRPZ123ZNgFTPwHuYuXVG0OZosdftK3b86KFpmc76T7l7btUtqKiiPp4fC63lqT
        m5KuSKQyCdAYFxXsPhmKu9ebpg+6CEBIgpb4o=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes128-ctr", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczEyOC1jdHIAAAAGYmNyeXB0AAAAGAAAABAPGlVT34
        A5qm37zEOKQuGzAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoH/tk0rYEfJ45w4cxCRnPMXa1rvN9NkmWwF2Bm
        xtg2YjfWyxoQQg5PK1sB9+3IqTBxXZW4cT9K8yvgaBdzxOQIBvkPyt0d/jFbkENSwI9R5Z
        IVven9nWV7A1lQEuTE4Iz+Rl3yFIcuc08y3GU7ds2oeldbxsfHX0OvrLzs8KmDsgAs6QJe
        PQ4VMYKdwuGMtGq8TuIMe322sgBEb5/rA5Yhk=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes192-ctr", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczE5Mi1jdHIAAAAGYmNyeXB0AAAAGAAAABCK4QQLVk
        bFiOu6lE+bVLDnAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoNh9TGnryfeVppq98FDkx8IqXvQ4b5HvyRXAGy
        HMGP0LimiId6wJ5fCvvaiOigK0aXFjJtEgf5mNe+4PjAVNs9jwD/haE3Y5ORCR13O/9CzM
        4r7J4kbaulEkOk6SOaSrblGn3LVY6V/+Ah/xAS9r+9c//X8rMNNIFs3P/Bnq59gAsoD3se
        x7IGS6UKmk/8rdi8/Cnw4gv4gBMNnFC2lNGYs=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes256-ctr", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAkpg4mvj
        qCVaz9IexZP9naAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAS7iwqUJEsLmPfw
        /3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoDTFEtcygkyJo73iK2iig1VYqWdTTKIqh2Dd6A
        VXlGM3csOWhEIqff51/jLIJGdPnD/A2sV4KbfDal4edETlLi8GhtWjK0se/3wE7+LSyiAN
        dWFYqkO5jT98sWhMJeXVoUxKmmfr0Y4dphUvUuKXH6Fr0FnZdr4noXRo2xhlscgyxj5EI5
        b6ZWJl/QRmqxsRlJ3cSo92TTAjj7/lKw+FLac=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes128-gcm@openssh.com", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAAFmFlczEyOC1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA
        AAGAAAABAtZ21PZDv2MYxl/bpySHf9AAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA
        IAS7iwqUJEsLmPfw/3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoBhc+DBtOTnKkbqPtgTJxN
        ZRsn4j1J0MCZqtf91FSWgkag7p93G8G9tncQm+GNduZUHX9OYgpMYcygtEVMD9PJHvQOwK
        Rzb+6L4Q1+pbxoefrYcw/RIvPt5pIgNppWaLVcRkm7Z/2CRmV1R2QX1g/2dqDh2qc7R/nk
        iTRVgQcVTkCGiB9J9ldSRnfga9ccNJpl8iyaI1XWmSww/NAj6TnAHNqrH1oe18ygVe8BSL
        wwEn
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("aes256-gcm@openssh.com", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA
        AAGAAAABBRlZDy34Omap9JFjkGjo1GAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA
        IAS7iwqUJEsLmPfw/3t1vCM7Q+7UcoSVkKk7AX6qtf6+AAAAoLpME+i2eTsWf0FBoy4u1N
        tdfV92w2RoF4iwTWDth4yOi4AUdH6bZrWQkoP6JeB12ppq8vVU1h7umxvrqOvF1xxTPwaH
        dUz6aZIcCNOQM9wgvdEqViFvAot5zvjKpc5fAyiY/lmaqmTj906l48HIX9E5VBEB9wmpQG
        G+xWZQWxkaqVxkHPlGAavtt7Yaj+KYqxulMDmxNZMfnP1opMnDHtUXz+O0rNotgd86c781
        okjt
        -----END OPENSSH PRIVATE KEY-----
        """),
        ("chacha20-poly1305@openssh.com", """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAABm
        JjcnlwdAAAABgAAAAQDFsfLK3f3ZRHKiqLsigt6AAAAAQAAAABAAAAMwAAAAtzc2gtZWQy
        NTUxOQAAACAEu4sKlCRLC5j38P97dbwjO0Pu1HKElZCpOwF+qrX+vgAAAJhUjtFT1i+rcC
        FfqOBfJexYlVKGgvGprkRiRDIhqDhv4tyNOT9a2A1eCxYpMs0j4jNlylxPvOn5lph8mFnw
        7HN2ohYf1yGYeylYxsfPhtVtokSitRr86BUIX9jzAkL6uL67KAjtmWW8wi0ZTkDfkGIsAk
        A75UxgY1TmeeQfFKaWD6lvQ8jG9gsMOo81dZYD4+Jg7jVyZUKiFMeVrwPR5KAhdURxPkb4
        OwI=
        -----END OPENSSH PRIVATE KEY-----
        """),
        ]
    }

    private var allCipherFingerprint: String {
        "SHA256:mijvEOytngEnZpg/OcBPop4vgBgORKPkdImSG7T9P5U"
    }

    func testParsesEd25519() throws {
        let key = try OpenSSHKeyParser.parse(pem: ed25519PEM)
        XCTAssertEqual(key.kind, .softwareEd25519)
        XCTAssertEqual(key.comment, "fixture@clavis")
        XCTAssertEqual(key.secret.data.count, 32)
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(),
                       "AAAAC3NzaC1lZDI1NTE5AAAAIA42IhRX/WbXPjd6koVaws5ffB20qdJDtnHLgi4U8jxe")
    }

    func testParsesECDSAP256() throws {
        let key = try OpenSSHKeyParser.parse(pem: ecdsaPEM)
        XCTAssertEqual(key.kind, .softwareP256)
        XCTAssertEqual(key.comment, "fixture-p256@clavis")
        XCTAssertEqual(key.secret.data.count, 32)
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFNK6/nlr11SF8PoVMEStGPHnAsGpYfcMJf+IUhMzCT0HLGTg72Vmf22QUHke6NY2Ef/jG0AYpUB2wZhbkvCc88=")
    }

    func testParsesECDSAP384AndP521() throws {
        let p384 = try OpenSSHKeyParser.parse(pem: ecdsaP384PEM)
        XCTAssertEqual(p384.kind, .softwareP384)
        XCTAssertEqual(p384.comment, "fixture-p384@clavis")
        XCTAssertEqual(p384.secret.data.count, 48)
        XCTAssertEqual(p384.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBII8BLICNteoev0DygQdCFtsAHA7ESz//7WLueSLoAwX6QHfzzs1FtzbPmtYxIEtE8pge+zORkhA4vuzXHq4HwcO2Bauf6GMua7wl8cSN0imBUNjb4lR/jUeSYKCtqLBMg==")

        let p521 = try OpenSSHKeyParser.parse(pem: ecdsaP521PEM)
        XCTAssertEqual(p521.kind, .softwareP521)
        XCTAssertEqual(p521.comment, "fixture-p521@clavis")
        XCTAssertEqual(p521.secret.data.count, 66)
        XCTAssertEqual(p521.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEDQk71Rf+1hfsWn1oFrtu0QZqHD4pxIEXuFxxlWvq/mhgHfl/iBNOLOK3Mef7wKdnfRUSgimdVcPbt1kdb8csYtgEX6JnaroyCXlRAOjwaGv8vBhfhSme9vfPpE7/3VEZEYOoghoVWbHibD6uU0rbhqqfpLW/qj4hTfJZF03hVtcu6HA==")
    }

    func testParsesRSAAndRebuildsSignablePKCS1() throws {
        let key = try OpenSSHKeyParser.parse(pem: rsaPEM)
        XCTAssertEqual(key.kind, .softwareRSA)
        XCTAssertEqual(key.comment, "fixture-rsa@clavis")
        XCTAssertGreaterThan(key.secret.data.count, 1000)
        XCTAssertEqual(SSHKeyFormat.rsaModulusBits(key.publicKeyBlob), 3072)
        let secKey = try KeychainService.rsaPrivateKey(fromPKCS1: key.secret.data)
        XCTAssertEqual(KeychainService.rsaPublicKeyBlob(from: secKey), key.publicKeyBlob)

        // The CRT exponents are rebuilt from n/e/d/p/q; a wrong dP/dQ would
        // make SecKey produce an unverifiable signature.
        let message = Data("imported rsa fixture".utf8)
        var error: Unmanaged<CFError>?
        let signature = SecKeyCreateSignature(
            secKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            message as CFData,
            &error
        ) as Data?
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(secKey))
        XCTAssertTrue(SecKeyVerifySignature(
            publicKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            message as CFData,
            try XCTUnwrap(signature) as CFData,
            nil
        ))
    }

    func testShortECDSAScalarRoundTripsThroughOpenSSHExport() throws {
        // Scalar 1 is encoded as a one-byte mpint; the parser must left-pad it
        // back to the curve coordinate length.
        let p256Scalar = Data(repeating: 0, count: 31) + Data([1])
        let p256 = try P256.Signing.PrivateKey(rawRepresentation: p256Scalar)
        let p256Blob = SSHKeyFormat.ecdsa(curve: .p256, x963: p256.publicKey.x963Representation)
        let p256PEM = try OpenSSHKeyExporter.pem(
            kind: .softwareP256,
            publicKeyBlob: p256Blob,
            secret: p256.rawRepresentation,
            comment: "short-p256"
        )
        let parsedP256 = try OpenSSHKeyParser.parse(pem: p256PEM)
        XCTAssertEqual(parsedP256.secret.data, p256Scalar)
        XCTAssertEqual(parsedP256.publicKeyBlob, p256Blob)

        let p521Scalar = Data(repeating: 0, count: 65) + Data([1])
        let p521 = try P521.Signing.PrivateKey(rawRepresentation: p521Scalar)
        let p521Blob = SSHKeyFormat.ecdsa(curve: .p521, x963: p521.publicKey.x963Representation)
        let p521PEM = try OpenSSHKeyExporter.pem(
            kind: .softwareP521,
            publicKeyBlob: p521Blob,
            secret: p521.rawRepresentation,
            comment: "short-p521"
        )
        let parsedP521 = try OpenSSHKeyParser.parse(pem: p521PEM)
        XCTAssertEqual(parsedP521.secret.data, p521Scalar)
        XCTAssertEqual(parsedP521.publicKeyBlob, p521Blob)
    }

    func testRejectsRSAKeysOutsideSupportedSizeRange() throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 1024,
            kSecAttrIsPermanent: false
        ]
        var error: Unmanaged<CFError>?
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(key, &error) as Data?)
        let blob = try XCTUnwrap(KeychainService.rsaPublicKeyBlob(from: key))
        let pem = try OpenSSHKeyExporter.pem(
            kind: .softwareRSA,
            publicKeyBlob: blob,
            secret: der,
            comment: "rsa-1024"
        )

        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: pem)) { error in
            XCTAssertEqual(
                error.localizedDescription,
                KeychainError.invalidImportedKey(
                    L10n.t("RSA 密钥长度必须在 2048–4096 位之间。")
                ).localizedDescription
            )
        }
        XCTAssertThrowsError(try KeychainService.generateRSAKey(bits: 1024))
        XCTAssertThrowsError(try KeychainService.generateRSAKey(bits: 8192))
        XCTAssertThrowsError(try KeychainService.generateRSAKey(bits: 2050))
    }

    func testExportedOpenSSHKeysParseBack() throws {
        let fixtures = [
            try OpenSSHKeyParser.parse(pem: ed25519PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaPEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP384PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP521PEM),
            try OpenSSHKeyParser.parse(pem: rsaPEM)
        ]

        for fixture in fixtures {
            let pem = try OpenSSHKeyExporter.pem(
                kind: fixture.kind,
                publicKeyBlob: fixture.publicKeyBlob,
                secret: fixture.secret.data,
                comment: fixture.comment
            )
            XCTAssertTrue(pem.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----"))
            let parsed = try OpenSSHKeyParser.parse(pem: pem)
            XCTAssertEqual(parsed.kind, fixture.kind)
            XCTAssertEqual(parsed.publicKeyBlob, fixture.publicKeyBlob)
            XCTAssertEqual(parsed.secret.data, fixture.secret.data)
            XCTAssertEqual(parsed.comment, fixture.comment)
        }
    }

    func testExportedKeysAreAcceptedBySystemSSHKeygen() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen") else {
            throw XCTSkip("ssh-keygen is not available")
        }
        let fixtures = [
            try OpenSSHKeyParser.parse(pem: ed25519PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP384PEM),
            try OpenSSHKeyParser.parse(pem: rsaPEM)
        ]
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisExportTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        for (index, fixture) in fixtures.enumerated() {
            let url = directory.appendingPathComponent("key-\(index)")
            let pem = try OpenSSHKeyExporter.pem(
                kind: fixture.kind,
                publicKeyBlob: fixture.publicKeyBlob,
                secret: fixture.secret.data,
                comment: fixture.comment
            )
            try Data(pem.utf8).write(to: url)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: url.path
            )

            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            process.arguments = ["-y", "-P", "", "-f", url.path]
            let stdout = Pipe()
            let stderr = Pipe()
            process.standardOutput = stdout
            process.standardError = stderr
            try process.run()
            process.waitUntilExit()
            let output = String(
                data: stdout.fileHandleForReading.readDataToEndOfFile(),
                encoding: .utf8
            ) ?? ""
            XCTAssertEqual(
                process.terminationStatus,
                0,
                "ssh-keygen rejected \(fixture.kind): \(String(data: stderr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "")"
            )
            let expected = SSHKeyFormat.authorizedKeysLine(
                keyBlob: fixture.publicKeyBlob,
                comment: fixture.comment
            )
            XCTAssertEqual(
                output.trimmingCharacters(in: .whitespacesAndNewlines),
                expected
            )
        }
    }

    func testImportsEncryptedKeys() throws {
        for (label, pem, kind, fingerprint) in encryptedFixtures {
            let key = try OpenSSHKeyParser.parse(pem: pem, passphrase: "clavis-test-pass")
            XCTAssertEqual(key.kind, kind, label)
            XCTAssertEqual(SSHKeyFormat.fingerprint(key.publicKeyBlob), fingerprint, label)
            XCTAssertFalse(key.comment.isEmpty, label)
            XCTAssertFalse(key.secret.data.isEmpty, label)
        }

        let p384 = try OpenSSHKeyParser.parse(pem: encryptedP384PEM, passphrase: "clavis-test-pass")
        XCTAssertEqual(p384.secret.data.count, 48)
        let rsa = try OpenSSHKeyParser.parse(pem: encryptedRSAPEM, passphrase: "clavis-test-pass")
        XCTAssertGreaterThan(rsa.secret.data.count, 1000)
    }

    func testEncryptedKeyRequiresPassphrase() {
        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: encryptedEd25519PEM)) { error in
            XCTAssertEqual(
                error.localizedDescription,
                L10n.t("无法导入密钥：%@", L10n.t("此私钥已加密，请输入口令。"))
            )
        }
    }

    func testWrongPassphraseIsRejected() {
        for (label, pem, _, _) in encryptedFixtures {
            XCTAssertThrowsError(
                try OpenSSHKeyParser.parse(pem: pem, passphrase: "wrong-passphrase"),
                label
            ) { error in
                XCTAssertEqual(
                    error.localizedDescription,
                    L10n.t("无法导入密钥：%@", L10n.t("口令不正确，或私钥数据已损坏。")),
                    label
                )
            }
        }
    }

    func testImportsEveryOpenSSHCipher() throws {
        for (cipher, pem) in allCipherFixtures {
            let key = try OpenSSHKeyParser.parse(pem: pem, passphrase: "clavis-test-pass")
            XCTAssertEqual(key.kind, .softwareEd25519, cipher)
            XCTAssertEqual(SSHKeyFormat.fingerprint(key.publicKeyBlob), allCipherFingerprint, cipher)
            XCTAssertEqual(key.comment, "clavis-test-pass", cipher)
            XCTAssertEqual(key.secret.data.count, 32, cipher)

            XCTAssertThrowsError(
                try OpenSSHKeyParser.parse(pem: pem, passphrase: "wrong-passphrase"),
                cipher
            ) { error in
                XCTAssertEqual(
                    error.localizedDescription,
                    L10n.t("无法导入密钥：%@", L10n.t("口令不正确，或私钥数据已损坏。")),
                    cipher
                )
            }
        }
    }

    func testImportsAESGCMFixture() throws {
        let key = try OpenSSHKeyParser.parse(pem: encryptedGCMPEM, passphrase: "clavis-test-pass")
        XCTAssertEqual(key.kind, .softwareEd25519)
        XCTAssertEqual(SSHKeyFormat.fingerprint(key.publicKeyBlob),
                       "SHA256:koNsUSqYFlZ6YZWh2bxy9/uS9ks4RrLrNsdItZNpyk8")
    }

    func testUnsupportedCipherIsReportedClearly() {
        XCTAssertNil(OpenSSHCipherSpec("not-a-real-cipher"))
        XCTAssertNil(OpenSSHCipherSpec("aes512-ctr"))
    }

    func testRejectsGarbage() {
        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: "not a key"))
    }
}
