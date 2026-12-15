window.BENCHMARK_DATA = {
  "lastUpdate": 1797356106423,
  "repoUrl": "https://github.com/dangel34/PQ-File-Encryption",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "6230674ce08418e56758adebf2cb252c0973812b",
          "message": "chore: update checkout command in CI workflow for gh-pages initialization\n\n- Modified the CI workflow to change the checkout command after pushing to the gh-pages branch, ensuring it checks out the specific commit SHA instead of the previous branch. This improves the workflow's reliability and consistency in subsequent steps.",
          "timestamp": "2026-05-21T10:10:57-04:00",
          "tree_id": "f27e789371e49689b57957baec3a8b1d314d0997",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/6230674ce08418e56758adebf2cb252c0973812b"
        },
        "date": 1779373019625,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 62387,
            "range": "± 5066",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1002172,
            "range": "± 4579",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 110437035,
            "range": "± 958251",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 101656,
            "range": "± 1148",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1012713,
            "range": "± 4505",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98454024,
            "range": "± 419770",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 63629,
            "range": "± 540",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 971778,
            "range": "± 18640",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100220365,
            "range": "± 1182010",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 105000,
            "range": "± 1874",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1015668,
            "range": "± 27298",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100659503,
            "range": "± 463065",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52008,
            "range": "± 351",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "c06be9ac92d90f671a38bbc78d32dea1e65926a5",
          "message": "chore: bump version to 3.1.0",
          "timestamp": "2026-05-21T10:19:23-04:00",
          "tree_id": "2acb4fd5f3eaa4dcf88272f5dce0dec10d2e9032",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/c06be9ac92d90f671a38bbc78d32dea1e65926a5"
        },
        "date": 1779373516942,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 62663,
            "range": "± 4651",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1008967,
            "range": "± 5034",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 112550273,
            "range": "± 681812",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 101195,
            "range": "± 1876",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1019063,
            "range": "± 28599",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98917811,
            "range": "± 921480",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 62860,
            "range": "± 538",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 975467,
            "range": "± 48029",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 101421969,
            "range": "± 1947392",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 103617,
            "range": "± 2672",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1021053,
            "range": "± 27081",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100708390,
            "range": "± 523267",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52325,
            "range": "± 526",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "b32c28e94a4313cd873484c6630938e4a9170f93",
          "message": "feat: add ML-KEM-512 support in key generation UI\n\n- Introduced ML-KEM-512 as a selectable key generation algorithm in the GUI.\n- Updated the description for ML-KEM-512 to clarify its security level and characteristics.\n- Enhanced the user interface to accommodate the new algorithm option.",
          "timestamp": "2026-05-21T11:01:38-04:00",
          "tree_id": "aa15baee0e71baaf572765acbfd1273c8f5bdcaf",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/b32c28e94a4313cd873484c6630938e4a9170f93"
        },
        "date": 1779376061827,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 61724,
            "range": "± 5022",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1002726,
            "range": "± 4830",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 112012066,
            "range": "± 1193207",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 101969,
            "range": "± 517",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1019151,
            "range": "± 5570",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 99316009,
            "range": "± 1197493",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 63743,
            "range": "± 300",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 980347,
            "range": "± 8593",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 102796051,
            "range": "± 2705270",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 104509,
            "range": "± 1768",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1027065,
            "range": "± 8319",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101979666,
            "range": "± 2256078",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52330,
            "range": "± 265",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "f2027bc723bed980ad5655ff9cdf2d1b098d7c6b",
          "message": "feat: enhance encryption and decryption functions with must-use annotations\n\n- Added #[must_use] annotations to encryption and decryption functions to ensure results are utilized, preventing potential misuse.\n- Updated fuzz testing to generate keys with a specified length for improved consistency.\n- Introduced the zeroize crate for secure handling of sensitive data in the GUI, enhancing passphrase management.",
          "timestamp": "2026-05-21T11:13:38-04:00",
          "tree_id": "e6c1f754818391e93a11b0647460965ce8d8038c",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/f2027bc723bed980ad5655ff9cdf2d1b098d7c6b"
        },
        "date": 1779376782015,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 61800,
            "range": "± 5353",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1012554,
            "range": "± 9880",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 113132084,
            "range": "± 570817",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 102087,
            "range": "± 1092",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1018626,
            "range": "± 11543",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 99283963,
            "range": "± 1533643",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 63349,
            "range": "± 1207",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 972329,
            "range": "± 12796",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 102074463,
            "range": "± 2587785",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 106302,
            "range": "± 2672",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1016749,
            "range": "± 6929",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101478254,
            "range": "± 2115634",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52412,
            "range": "± 247",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "f90792d8787180a4fe693cae13a98e2a30ef2a42",
          "message": "feat: add comprehensive documentation for deployment and usage\n\n- Introduced detailed guides for deploying pqfile on Ubuntu with nginx, including security hardening and TLS configuration.\n- Added a quick start guide for installation and common workflows, covering key generation, encryption, and decryption processes.\n- Created a security policy document outlining supported versions and vulnerability reporting procedures.\n- Established a roadmap for future improvements and features, ensuring clarity on planned developments.\n- Included a changelog to document notable changes and version history for better tracking of updates.",
          "timestamp": "2026-05-21T12:51:47-04:00",
          "tree_id": "849ca685b4d4717bb5e3e011cf27e5e22b870a9d",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/f90792d8787180a4fe693cae13a98e2a30ef2a42"
        },
        "date": 1779382675910,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66390,
            "range": "± 4279",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1077873,
            "range": "± 8542",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 117122664,
            "range": "± 2412562",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110045,
            "range": "± 1188",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1095170,
            "range": "± 7201",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 105992145,
            "range": "± 1621150",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68702,
            "range": "± 678",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1106245,
            "range": "± 2415",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 113240262,
            "range": "± 1182833",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111090,
            "range": "± 1176",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1144861,
            "range": "± 3358",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 112793525,
            "range": "± 980782",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 56841,
            "range": "± 307",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "376bccc6d28b4b918a9a10bd78e0706036a15591",
          "message": "chore: update alert threshold in CI workflow\n\n- Increased the alert threshold from 110% to 125% in the CI workflow configuration to adjust the sensitivity of alerts during the build process.",
          "timestamp": "2026-05-21T13:25:06-04:00",
          "tree_id": "7c8f6ca2bc5405677e4cbb5035e02078a7f37251",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/376bccc6d28b4b918a9a10bd78e0706036a15591"
        },
        "date": 1779384654698,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67155,
            "range": "± 3964",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1076850,
            "range": "± 9981",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 116838036,
            "range": "± 3926467",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110466,
            "range": "± 2703",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1090839,
            "range": "± 2098",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 105496195,
            "range": "± 655140",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68377,
            "range": "± 2264",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1116951,
            "range": "± 10132",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 112208517,
            "range": "± 2877408",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 110837,
            "range": "± 1401",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1145493,
            "range": "± 16888",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111518661,
            "range": "± 2148660",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 56996,
            "range": "± 456",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "ffd533897966ccb882bd0cf8c463088d0c1903b5",
          "message": "feat: release version 3.2.0 with new features and improvements\n\n- Updated pqfile, pqfile-gui, and pqfile-desktop to version 3.2.0, introducing key revocation functionality and compress-then-encrypt support using zstd.\n- Added a new `rekey` command to allow changing recipients without re-encrypting the payload.\n- Implemented a streaming decryptor (`PqfReader`) for efficient decryption of files.\n- Enhanced the changelog and roadmap documentation to reflect new features and planned improvements.\n- Updated the CI configuration and project metadata to align with the new version.",
          "timestamp": "2026-05-21T14:23:55-04:00",
          "tree_id": "c7de183d18acfd6f7e0bb9917421e174ac621779",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/ffd533897966ccb882bd0cf8c463088d0c1903b5"
        },
        "date": 1779388208816,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 61349,
            "range": "± 5158",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1047383,
            "range": "± 10854",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 135772870,
            "range": "± 655211",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 100927,
            "range": "± 1074",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1022892,
            "range": "± 10055",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 112030570,
            "range": "± 539604",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 62953,
            "range": "± 378",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1017522,
            "range": "± 7428",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 115360029,
            "range": "± 1259617",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 102225,
            "range": "± 3341",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1062447,
            "range": "± 3146",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 114571953,
            "range": "± 527863",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53415,
            "range": "± 475",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "6ee0c7c7dc5496b446c41f56bdf2403c92b2a9c8",
          "message": "chore: bump version to 3.2.0",
          "timestamp": "2026-05-21T14:24:47-04:00",
          "tree_id": "098a3a7a4e1c2417c305bb168b63c6282d0e4ed7",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/6ee0c7c7dc5496b446c41f56bdf2403c92b2a9c8"
        },
        "date": 1779388260944,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66846,
            "range": "± 5905",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1077205,
            "range": "± 10802",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 118339161,
            "range": "± 1294501",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108290,
            "range": "± 551",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1090937,
            "range": "± 2823",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 107297265,
            "range": "± 2407827",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 67753,
            "range": "± 890",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1105553,
            "range": "± 6733",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 113178499,
            "range": "± 308135",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 109817,
            "range": "± 3382",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1144797,
            "range": "± 6881",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 112525330,
            "range": "± 239276",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 56945,
            "range": "± 894",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "3114c746c5f81617909604c12a888f5e6c529c22",
          "message": "feat: add support for encrypted archives and parallel processing\n\n- Introduced a new `create` function to generate encrypted archives from multiple files, including metadata for each entry.\n- Added an `extract` function to decrypt and extract files from the encrypted archive format.\n- Implemented a `list` function to read the archive manifest without decrypting the contents.\n- Enhanced encryption and decryption functions to support parallel processing using the `rayon` crate, improving performance for chunked files.\n- Updated documentation to include instructions for building and testing locally, as well as details on the new archive functionality.",
          "timestamp": "2026-05-27T09:26:17-04:00",
          "tree_id": "bf624594755efbd086ac014cb53e3cabff19da60",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/3114c746c5f81617909604c12a888f5e6c529c22"
        },
        "date": 1779888755650,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67395,
            "range": "± 4547",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1075710,
            "range": "± 16049",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 116125685,
            "range": "± 323655",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 111038,
            "range": "± 1324",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1100271,
            "range": "± 12813",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 106097343,
            "range": "± 3881540",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 67860,
            "range": "± 569",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1103541,
            "range": "± 17454",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 112597918,
            "range": "± 1792842",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112561,
            "range": "± 2174",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1177844,
            "range": "± 13548",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111992284,
            "range": "± 414492",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 57026,
            "range": "± 1238",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "58aca9a65aa6fa1758b54b7d2bea95607b78f39c",
          "message": "chore: bump version to 4.2.4",
          "timestamp": "2026-06-26T11:52:42-04:00",
          "tree_id": "e55b565b3bd9a83f4ebb5b719d4acab3b730b809",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/58aca9a65aa6fa1758b54b7d2bea95607b78f39c"
        },
        "date": 1782489386917,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 53044,
            "range": "± 2695",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 834322,
            "range": "± 49102",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 93967279,
            "range": "± 491549",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 85944,
            "range": "± 971",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 852592,
            "range": "± 23079",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 84465970,
            "range": "± 348005",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 53817,
            "range": "± 157",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 854942,
            "range": "± 7555",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 88298879,
            "range": "± 2288886",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 86969,
            "range": "± 1171",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 897100,
            "range": "± 10302",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 88999128,
            "range": "± 2329547",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 44699,
            "range": "± 599",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "53411dfe52a5eada99a7a823837df4d9cbe2b005",
          "message": "feat: enhance security and usability in file handling\n\n- Implemented bounded reads in decryption and encryption paths to prevent unbounded memory allocation.\n- Introduced a new `write_private_file` helper to ensure private key and Shamir share files are created with 0600 permissions on Unix.\n- Updated Shamir share handling to zeroize sensitive data and improved passphrase handling in the GUI.\n- Enhanced the CLI with atomic output file creation and interactive mode for user prompts.\n- Fixed various issues related to file permissions and memory safety across multiple modules.",
          "timestamp": "2026-06-29T15:39:12-04:00",
          "tree_id": "6085566efcbdd7c168629b8f8863182c087e8b12",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/53411dfe52a5eada99a7a823837df4d9cbe2b005"
        },
        "date": 1782762153656,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 63122,
            "range": "± 483",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1001640,
            "range": "± 5557",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 112754805,
            "range": "± 1047936",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 101169,
            "range": "± 164",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1002997,
            "range": "± 50461",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98161905,
            "range": "± 327920",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 64573,
            "range": "± 292",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 974087,
            "range": "± 4856",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 101364423,
            "range": "± 347249",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 104004,
            "range": "± 1103",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1015206,
            "range": "± 33172",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100694380,
            "range": "± 234487",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52329,
            "range": "± 269",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "59b12f816a28545888117c729d3b033081e3b4b1",
          "message": "refactor: streamline encryption code in repassphrase.rs\n\n- Simplified the encryption call by removing unnecessary line breaks for better readability.\n- Maintained functionality while enhancing code clarity.",
          "timestamp": "2026-07-01T12:42:43-04:00",
          "tree_id": "4aec0119ae0b4b8958d92b7a1772c3040dc0066b",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/59b12f816a28545888117c729d3b033081e3b4b1"
        },
        "date": 1782924441160,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 62190,
            "range": "± 591",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1012856,
            "range": "± 26220",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 111637499,
            "range": "± 399275",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 99299,
            "range": "± 384",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1020582,
            "range": "± 11876",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98957551,
            "range": "± 2070530",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 63981,
            "range": "± 8254",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 985589,
            "range": "± 11445",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 102030890,
            "range": "± 242932",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 105075,
            "range": "± 389",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1026204,
            "range": "± 17783",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101370865,
            "range": "± 422562",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52160,
            "range": "± 250",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "1ca45c40a1a3822a8ca400c5851f13036af719c6",
          "message": "feat: add SonarQube configuration for project analysis\n\n- Introduced `sonar-project.properties` to define project metadata and coverage exclusions for SonarQube analysis.\n- Created a GitHub Actions workflow (`sonarqube.yml`) to automate SonarQube scans on push and pull request events.\n- Updated `bump-version.ps1` to synchronize the project version in `sonar-project.properties` with the main versioning scheme.",
          "timestamp": "2026-07-01T18:22:19-04:00",
          "tree_id": "f67efb1de30ef00e8a7dc21f9ee23045e6d36694",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/1ca45c40a1a3822a8ca400c5851f13036af719c6"
        },
        "date": 1782944740323,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 60585,
            "range": "± 228",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1030228,
            "range": "± 15654",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 132339589,
            "range": "± 1063208",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 100400,
            "range": "± 552",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1003387,
            "range": "± 10343",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 108921490,
            "range": "± 1080076",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 62977,
            "range": "± 274",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1023758,
            "range": "± 14219",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 113455121,
            "range": "± 548254",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 104389,
            "range": "± 224",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1052730,
            "range": "± 9463",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111921120,
            "range": "± 399669",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 52758,
            "range": "± 174",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "32c5f3681e574582c9d1ec15d4ce0d7cff99b6b4",
          "message": "feat: implement SLH-DSA-SHAKE-192f signatures and enhance key management\n\n- Added support for SLH-DSA-SHAKE-192f signatures (FIPS 205) as a hash-based alternative to ML-DSA-65 for long-lived signatures.\n- Updated key generation and parsing to accommodate both ML-DSA-65 and SLH-DSA-SHAKE-192f algorithms.\n- Enhanced encryption and decryption processes for SLH-DSA signing keys, including new PEM formats and error handling.\n- Updated documentation to reflect changes in signature algorithms and key management functionalities.",
          "timestamp": "2026-07-02T10:56:16-04:00",
          "tree_id": "4a5e42d9f4160a13ccadb25f9f5e9a9a42ba975f",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/32c5f3681e574582c9d1ec15d4ce0d7cff99b6b4"
        },
        "date": 1783004377810,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 60769,
            "range": "± 554",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1015340,
            "range": "± 6505",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 112355940,
            "range": "± 303218",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 98806,
            "range": "± 1791",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1006902,
            "range": "± 27446",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98121362,
            "range": "± 194102",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 64347,
            "range": "± 1218",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1016276,
            "range": "± 35032",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100384803,
            "range": "± 195075",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 103369,
            "range": "± 432",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1042513,
            "range": "± 8812",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99708962,
            "range": "± 136348",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 51549,
            "range": "± 2876",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "0baf833e51349bbd56f4f244426b23197786b56f",
          "message": "feat: implement keyfile second factor for passphrase encryption and enhance archive functionality\n\n- Introduced a keyfile second factor for passphrase-only encryption in v10 format, requiring both a passphrase and a keyfile for decryption.\n- Updated the encryption and decryption processes to handle keyfile integration, including new error handling for missing or unnecessary keyfiles.\n- Enhanced the `pqfile archive` command to support recursive directory archiving, rejecting symlinks and special files, and ensuring case-insensitive name collision checks.\n- Updated documentation to reflect new features and usage instructions for keyfile encryption and recursive archiving.",
          "timestamp": "2026-07-04T20:45:34-04:00",
          "tree_id": "9f5add415f67d9f295588507c5bdbe6f9debcb75",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/0baf833e51349bbd56f4f244426b23197786b56f"
        },
        "date": 1783212609040,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 59421,
            "range": "± 2095",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 951894,
            "range": "± 2752",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107023594,
            "range": "± 415122",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93844,
            "range": "± 252",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 961156,
            "range": "± 45914",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 94230839,
            "range": "± 2792992",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 60832,
            "range": "± 626",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 965276,
            "range": "± 11036",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100703355,
            "range": "± 382767",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 96890,
            "range": "± 363",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1000060,
            "range": "± 5160",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99906393,
            "range": "± 2060176",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48879,
            "range": "± 443",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "16dfe177b814154386c51199228b4f279bba1b1c",
          "message": "fix: remove problematic Microsoft package repositories in CI workflows\n\n- Added commands to remove the Microsoft package repositories from the apt sources list in CI workflows to prevent intermittent failures during `apt-get update`.\n- This change is applied across the CI, release, and SonarQube workflows to ensure consistent behavior and reliability in dependency installation.",
          "timestamp": "2026-07-07T16:46:00-04:00",
          "tree_id": "13e8d6effdeea046792a36d185565133cbf366ce",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/16dfe177b814154386c51199228b4f279bba1b1c"
        },
        "date": 1783457417174,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 62410,
            "range": "± 1189",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1040922,
            "range": "± 4911",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 113693106,
            "range": "± 4025567",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 100568,
            "range": "± 349",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1052251,
            "range": "± 14760",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103081738,
            "range": "± 142441",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 66067,
            "range": "± 879",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1086276,
            "range": "± 37513",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 110516081,
            "range": "± 244236",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 104790,
            "range": "± 1688",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1125656,
            "range": "± 4431",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 110412049,
            "range": "± 1101970",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 54305,
            "range": "± 687",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "55a1c99271ef95f7d62349d868775e48469e2fae",
          "message": "refactor: improve encryption and decryption stream handling\n\n- Refactored the `decrypt_stream` and `encrypt_stream` functions to enhance clarity and maintainability.\n- Introduced helper functions for initializing decryption and reading single/multi-recipient headers, improving code organization.\n- Updated nonce and key commitment handling for better security practices.\n- Enhanced error handling and documentation for the encryption and decryption processes.\n- Streamlined the integration of session keys and cipher initialization in the encryption workflow.",
          "timestamp": "2026-07-08T09:41:54-04:00",
          "tree_id": "18ec721b7777568dc06c455e2e072ca982d0edb4",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/55a1c99271ef95f7d62349d868775e48469e2fae"
        },
        "date": 1783518347595,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 58838,
            "range": "± 173",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 946622,
            "range": "± 8351",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 104795792,
            "range": "± 358573",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93471,
            "range": "± 584",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 953117,
            "range": "± 3023",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93137999,
            "range": "± 235427",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 61552,
            "range": "± 424",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 959517,
            "range": "± 2035",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 98953370,
            "range": "± 164103",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 96548,
            "range": "± 962",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 996815,
            "range": "± 7480",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 98847575,
            "range": "± 376179",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48755,
            "range": "± 150",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "15cb4ef17e49420a81ee0657a6a3b3857be658dd",
          "message": "chore(deps): update dependency versions in config.toml and imports.lock\n\n- Bumped versions of several dependencies in `config.toml`, including `bytes`, `crossbeam-deque`, `crossbeam-epoch`, `crossbeam-utils`, `curve25519-dalek`, `inotify`, `jobserver`, `memchr`, `pxfm`, `rustc-hash`, `rustversion`, `x25519-dalek`, `zbus`, `zbus_macros`, `zbus_names`, `zbus_xml`, `zerocopy`, `zerocopy-derive`, `zvariant`, `zvariant_derive`, and `zvariant_utils` to their latest releases for improved performance and security.\n- Updated `imports.lock` to reflect new audits for `fiat-crypto` and `objc2-core-graphics`, ensuring compliance with safety criteria.",
          "timestamp": "2026-07-08T11:01:36-04:00",
          "tree_id": "e43e715c745bf9f921b94097ef855873aa73af74",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/15cb4ef17e49420a81ee0657a6a3b3857be658dd"
        },
        "date": 1783523129418,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 58329,
            "range": "± 913",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 946197,
            "range": "± 6626",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106241353,
            "range": "± 628199",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93059,
            "range": "± 286",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 952172,
            "range": "± 15840",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93547191,
            "range": "± 393429",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 60937,
            "range": "± 986",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 959469,
            "range": "± 6070",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99860121,
            "range": "± 1927746",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 97850,
            "range": "± 1811",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 993168,
            "range": "± 6488",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 98359139,
            "range": "± 439797",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 49090,
            "range": "± 175",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "f7038b52f9c0401855bd248a772779521ec67fd7",
          "message": "chore(deps): update dependency versions in Cargo.lock and CI workflows\n\n- Updated several dependencies in `Cargo.lock` to their latest versions, including `bytemuck`, `cc`, `der`, `inotify`, `poly1305`, `polyval`, `rand`, `regex`, `regex-automata`, `zerocopy`, and `zerocopy-derive`, enhancing performance and security.\n- Adjusted the `.gitleaks.toml` configuration to consolidate allowlists into a single allowlist, improving clarity and ensuring proper application of rules.\n- Updated CI workflows to use the latest versions of `rust-toolchain` and `taiki-e/install-action`, ensuring compatibility and stability in the build process.",
          "timestamp": "2026-07-11T21:00:13-04:00",
          "tree_id": "3cae37b186fae8aa2f0061d9c130e4e18bd65ba5",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/f7038b52f9c0401855bd248a772779521ec67fd7"
        },
        "date": 1783818296940,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66903,
            "range": "± 745",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 961277,
            "range": "± 10557",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106427811,
            "range": "± 1729460",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 101252,
            "range": "± 512",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 972271,
            "range": "± 3709",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93862296,
            "range": "± 274142",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69255,
            "range": "± 316",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 976563,
            "range": "± 2790",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100176208,
            "range": "± 304138",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 104694,
            "range": "± 907",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1014154,
            "range": "± 14285",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99230480,
            "range": "± 515012",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48877,
            "range": "± 107",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "5b477ebfc09364947c892d95b47995cb1092076b",
          "message": "chore: bump version to 4.3.0",
          "timestamp": "2026-07-11T21:15:50-04:00",
          "tree_id": "c5d24f02a3e31285d833b98b575f51c54a49a203",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/5b477ebfc09364947c892d95b47995cb1092076b"
        },
        "date": 1783819176926,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67084,
            "range": "± 355",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 972204,
            "range": "± 6581",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106813138,
            "range": "± 457133",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 104480,
            "range": "± 11275",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 972344,
            "range": "± 16051",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93507465,
            "range": "± 538145",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68879,
            "range": "± 1019",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 975035,
            "range": "± 9023",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100042512,
            "range": "± 2338082",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 105619,
            "range": "± 4352",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1006468,
            "range": "± 16473",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 98722641,
            "range": "± 1374385",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48916,
            "range": "± 6745",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "66f873e088759230f243ff633e8a0ff0198a93f4",
          "message": "chore(deps): update Cargo.lock and CI workflows with new dependencies and benchmarks\n\n- Added new dependencies including `bincode`, `derive_more`, and `iai-callgrind` to `Cargo.lock`, enhancing serialization and benchmarking capabilities.\n- Introduced deterministic instruction-count benchmarks using `iai-callgrind` in `benches/iai.rs`, gated in CI to ensure performance regressions are tracked.\n- Updated CI workflows to include the new `iai-bench` job for running benchmarks and added a `kem-libcrux-check` job to verify the optional ML-KEM backend.\n- Enhanced documentation in `ROADMAP.md` to reflect the addition of the deterministic benchmark gate and optional backend features.",
          "timestamp": "2026-07-12T13:52:19-04:00",
          "tree_id": "6c5cbdf27fad6851cc135d1041fa6fb9828eb6b5",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/66f873e088759230f243ff633e8a0ff0198a93f4"
        },
        "date": 1783878959857,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66982,
            "range": "± 491",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 961975,
            "range": "± 13836",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 104533427,
            "range": "± 278673",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110365,
            "range": "± 508",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 974708,
            "range": "± 1990",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93079606,
            "range": "± 379728",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68166,
            "range": "± 307",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1017494,
            "range": "± 7273",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 98994045,
            "range": "± 233277",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 109556,
            "range": "± 637",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1015826,
            "range": "± 15128",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 98534673,
            "range": "± 352008",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48375,
            "range": "± 93",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "ea1e6e8bf5e9c35765a4ef53f2fc06c877b9a97f",
          "message": "test: add validation tests for key lengths in encryption and decryption\n\n- Introduced new tests to ensure that the encryption and decryption functions reject malformed or incorrectly sized keys for various key lengths (512, 768, and 1024).\n- Added tests for validating the key derived from a seed and checking for out-of-range coefficients in the KEM backend.\n- Enhanced the `split_key` and `reconstruct_key` functionality with tests for hybrid key reconstruction.\n- Updated `deny.toml` to clarify the status of unmaintained dependencies related to the testing framework.",
          "timestamp": "2026-07-13T08:52:51-04:00",
          "tree_id": "2984fca5b0736b9ff884ad8d107d383d444c705a",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/ea1e6e8bf5e9c35765a4ef53f2fc06c877b9a97f"
        },
        "date": 1783947425453,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 74122,
            "range": "± 1972",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1055752,
            "range": "± 24861",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 113685468,
            "range": "± 597813",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 118182,
            "range": "± 1457",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1076697,
            "range": "± 16146",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103055018,
            "range": "± 1717759",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74494,
            "range": "± 478",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1100321,
            "range": "± 3377",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111103751,
            "range": "± 1953282",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 120293,
            "range": "± 848",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1152860,
            "range": "± 36284",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 110928419,
            "range": "± 315291",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53768,
            "range": "± 1267",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "b5bb82e9a92a2fbd38838b09645dd2b3bead410b",
          "message": "chore(deps): update dependency versions in Cargo.lock and config.toml\n\n- Bumped versions of `apple-native-keyring-store`, `uuid`, and `zmij` in `Cargo.lock` to their latest releases for improved functionality and security.\n- Updated corresponding versions in `supply-chain/config.toml` to maintain consistency across the project.\n- Adjusted CI workflows to streamline the testing process by removing redundant coverage reporting steps.",
          "timestamp": "2026-07-13T09:23:52-04:00",
          "tree_id": "908f0f3339366bd2994b7ada74d257f5709bc582",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/b5bb82e9a92a2fbd38838b09645dd2b3bead410b"
        },
        "date": 1783949247367,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 71671,
            "range": "± 1180",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1057880,
            "range": "± 6154",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 114770543,
            "range": "± 3729383",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 124125,
            "range": "± 427",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1082258,
            "range": "± 5133",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103766953,
            "range": "± 163530",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 73791,
            "range": "± 902",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1100172,
            "range": "± 4527",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111119789,
            "range": "± 1816051",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 124666,
            "range": "± 678",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1155242,
            "range": "± 5711",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 110979517,
            "range": "± 399241",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53739,
            "range": "± 218",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "fc49cb32676751910ed039ed4eb2fa1e9c8b0624",
          "message": "feat(cert): introduce signable public key certificates for enhanced PKI support\n\n- Added a new `pqfile::cert` module that implements a minimal PKI layer, allowing for the issuance and verification of signable public key certificates.\n- Certificates include a human-readable label, validity window, and an allowed-use bitmask for encryption and signing.\n- Implemented CLI commands `issue-cert` for creating certificates and `verify-cert` for validating them against a CA verifying key.\n- Updated error handling to include new certificate-related errors for invalidity and unauthorized use.\n- Enhanced documentation in `CHANGELOG.md` and `ROADMAP.md` to reflect these new features.",
          "timestamp": "2026-07-13T13:27:37-04:00",
          "tree_id": "7c64294323124add389a640d0f8969a47477f813",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/fc49cb32676751910ed039ed4eb2fa1e9c8b0624"
        },
        "date": 1783963882088,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67191,
            "range": "± 294",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 972718,
            "range": "± 3493",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 108670139,
            "range": "± 1687315",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109997,
            "range": "± 716",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 981503,
            "range": "± 19236",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 94968802,
            "range": "± 421974",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68584,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 971652,
            "range": "± 16779",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 101286441,
            "range": "± 716853",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 109289,
            "range": "± 474",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1018030,
            "range": "± 14267",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100115170,
            "range": "± 506508",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48165,
            "range": "± 134",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "247b9ceea09f1b3f8e020107190a7b1269c2f80a",
          "message": "fix(ci): shard mutants workflow and stop CPU oversubscription\n\nBaseline-timeout fix alone wasn't enough: without --test-threads=1,\n4 concurrent cargo-mutants jobs each parallelize internally across\nall CPUs, oversubscribing the runner and inflating mutant test runs\nto ~800s against a 204s baseline. At ~700 mutants that's 40+ hours,\nwhich is why prior scheduled runs were getting cancelled at the 6h\ndefault. Shard across 8 weekly runs (by ISO week) so each job only\ncovers a bounded slice, with manual dispatch able to target a\nspecific shard or run the full set deliberately.",
          "timestamp": "2026-07-13T21:19:44-04:00",
          "tree_id": "0e216a0b2a2044ded9377df65cccfd2ab158c884",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/247b9ceea09f1b3f8e020107190a7b1269c2f80a"
        },
        "date": 1783992209066,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66250,
            "range": "± 427",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 965227,
            "range": "± 6843",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107759208,
            "range": "± 1114044",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108549,
            "range": "± 616",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 984497,
            "range": "± 4377",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 95061834,
            "range": "± 484389",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69290,
            "range": "± 604",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 982101,
            "range": "± 4036",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100687850,
            "range": "± 576914",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111356,
            "range": "± 686",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1025406,
            "range": "± 13724",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100566694,
            "range": "± 670036",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48244,
            "range": "± 141",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "b03309ef29247a7791a4d0973947fe39a991c438",
          "message": "fix(ci): use double -- separator to reach the test binary\n\nSingle -- routes args to cargo test itself, which rejects\n--test-threads outright. cargo-mutants needs -- -- to forward past\ncargo test to the actual test binary. Caught by re-running the\nshard workflow before trusting its output.",
          "timestamp": "2026-07-13T21:25:47-04:00",
          "tree_id": "e10edcc3fcc38a09ad7b26313d3cad8fbc4fa478",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/b03309ef29247a7791a4d0973947fe39a991c438"
        },
        "date": 1783992585130,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66074,
            "range": "± 404",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 964728,
            "range": "± 2559",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 110482814,
            "range": "± 1075735",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 107535,
            "range": "± 573",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 974037,
            "range": "± 2319",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 96199985,
            "range": "± 745559",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69107,
            "range": "± 382",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 970771,
            "range": "± 2903",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 102053806,
            "range": "± 533512",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112826,
            "range": "± 794",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1192114,
            "range": "± 21935",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101398755,
            "range": "± 449442",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 47992,
            "range": "± 129",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "638dc6023e37e9d7f7364faa7fa1f0846defcd4e",
          "message": "fix(ci): drop --jobs 4 and --test-threads, run mutants serially\n\n--test-threads=1 fixed the arg-forwarding error but not the actual\nproblem: forcing each cargo test run to be single-threaded just\ntraded oversubscription-when-concurrent for slow-when-serial, netting\nabout the same throughput as running one mutant at a time and letting\nit use the whole machine. Do that directly instead - cargo-mutants\nalready defaults to --jobs 1.",
          "timestamp": "2026-07-14T08:41:15-04:00",
          "tree_id": "1b84c3204d720c405f69da6f1464f2d286390b79",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/638dc6023e37e9d7f7364faa7fa1f0846defcd4e"
        },
        "date": 1784033080376,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 56387,
            "range": "± 720",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 825081,
            "range": "± 8582",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 92303133,
            "range": "± 3963363",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 91618,
            "range": "± 1484",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 841774,
            "range": "± 1382",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 82199161,
            "range": "± 2586344",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 58375,
            "range": "± 979",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 845652,
            "range": "± 14302",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 87438871,
            "range": "± 1902556",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 93101,
            "range": "± 609",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 885046,
            "range": "± 21082",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 86312773,
            "range": "± 2384988",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41816,
            "range": "± 553",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "0404f7e3fcdce3d4f99515cc13dfc13d5af320ed",
          "message": "refactor(ui): improve code readability in app and widgets\n\n- Reformatted button creation in the `app.rs` file for better clarity and maintainability.\n- Enhanced the conditional structure in the `widgets.rs` file to improve readability of the tab selection logic.\n- Updated error message formatting in `doctor.rs` for improved clarity and consistency.",
          "timestamp": "2026-07-14T10:44:24-04:00",
          "tree_id": "8f74d5e39cff4e3c1abd32a3efc33b1810addd27",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/0404f7e3fcdce3d4f99515cc13dfc13d5af320ed"
        },
        "date": 1784040496075,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67123,
            "range": "± 421",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 962688,
            "range": "± 8951",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107035416,
            "range": "± 419566",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108800,
            "range": "± 1358",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 973643,
            "range": "± 3550",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93599479,
            "range": "± 270460",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68761,
            "range": "± 1433",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 971693,
            "range": "± 4307",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99302860,
            "range": "± 843622",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 110312,
            "range": "± 701",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1015233,
            "range": "± 11963",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99119508,
            "range": "± 421599",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48327,
            "range": "± 1112",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "c6d669831af005b75e510839a7dba7ef7865d1db",
          "message": "feat(tlock): implement time-locked encryption and WebAuthn PRF support\n\n- Introduced time-locked encryption (v11 format) using the `tlock` cargo feature, allowing files to be encrypted such that decryption is only possible after a specified drand beacon round is reached.\n- Added new commands for time-lock functionality: `pqfile encrypt --tlock-round <ROUND>` and `pqfile decrypt --tlock`.\n- Implemented WebAuthn PRF second factor for the web GUI, enabling browser-native passkey support for enhanced security.\n- Updated documentation in `CHANGELOG.md`, `FORMAT.md`, and `ROADMAP.md` to reflect new features and usage instructions.\n- Enhanced error handling for new scenarios related to time-locked encryption and WebAuthn PRF.\n- Updated dependencies in `Cargo.toml` and `Cargo.lock` to include necessary libraries for the new features.",
          "timestamp": "2026-07-15T10:53:50-04:00",
          "tree_id": "12a03b5dd6d705a1a42dc05e08bf216fe34f3b60",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/c6d669831af005b75e510839a7dba7ef7865d1db"
        },
        "date": 1784127442361,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 71642,
            "range": "± 290",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1057456,
            "range": "± 12189",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 115148236,
            "range": "± 292278",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 120757,
            "range": "± 3777",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1078237,
            "range": "± 15357",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103862379,
            "range": "± 1508711",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 72990,
            "range": "± 352",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1101767,
            "range": "± 14730",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 112643507,
            "range": "± 252918",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 123018,
            "range": "± 1947",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1154761,
            "range": "± 9968",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111644104,
            "range": "± 1638324",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 54070,
            "range": "± 253",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "4d9fabb9a01f115f33e4cacef212d2e85e406cc5",
          "message": "vet",
          "timestamp": "2026-07-15T11:12:19-04:00",
          "tree_id": "3cff4650ff551282cd154c9944c43cd4b6705697",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/4d9fabb9a01f115f33e4cacef212d2e85e406cc5"
        },
        "date": 1784128581318,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66804,
            "range": "± 1339",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 961131,
            "range": "± 6626",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105388861,
            "range": "± 1691793",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110542,
            "range": "± 1015",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 983211,
            "range": "± 5561",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93496961,
            "range": "± 455821",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 70043,
            "range": "± 848",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 974962,
            "range": "± 4544",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99569641,
            "range": "± 559730",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111944,
            "range": "± 568",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1021333,
            "range": "± 10029",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99644595,
            "range": "± 400429",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48345,
            "range": "± 262",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "d3c160b5429e2a1ef42b9e9e1d9cce3d7375378b",
          "message": "refactor(cert): streamline certificate signing and verification processes\n\n- Refactored the `issue_cert` and `revoke_cert` functions to utilize a shared `sign_and_frame` function, reducing code duplication.\n- Introduced `verify_signed_body` to handle signature verification for both certificates and revocation lists, enhancing maintainability.\n- Updated the `encrypt_seed` and `decrypt_seed` functions to use a generic `encrypt_fixed_secret` and `try_decrypt_fixed_secret` for improved code clarity and reusability.\n- Added a new `hex_lines` module for hex encoding/decoding, shared across FIDO2 and WebAuthn functionalities, improving code organization.\n- Enhanced error handling and documentation throughout the affected modules.",
          "timestamp": "2026-07-16T09:27:22-04:00",
          "tree_id": "d2f7108198d3fe119e538e55f4e9614048db307b",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/d3c160b5429e2a1ef42b9e9e1d9cce3d7375378b"
        },
        "date": 1784208721851,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67915,
            "range": "± 844",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 966251,
            "range": "± 7830",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107409572,
            "range": "± 733179",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109493,
            "range": "± 436",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 976502,
            "range": "± 8000",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93426816,
            "range": "± 2514091",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68666,
            "range": "± 995",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 968763,
            "range": "± 5120",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99344113,
            "range": "± 799517",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111848,
            "range": "± 780",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1015675,
            "range": "± 12958",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99221369,
            "range": "± 780733",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 47943,
            "range": "± 104",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "2dda0cc7e98398f857d56175321e6d0854c7858e",
          "message": "refactor(tabs): streamline button creation in GUI tabs\n\n- Replaced repetitive button creation code in various tabs with a shared `action_button` function for improved readability and maintainability.\n- Updated the `resolve_in_place_out_path` and `resolve_pqf_sibling_out_path` functions to centralize output path resolution logic, enhancing code clarity.\n- Refactored the `parse_enrollment_common` function in the `hex_lines` module to simplify parsing logic and improve error handling.\n- Enhanced the `read_all_hashing` function in `signcrypt.rs` for better code reuse between `signdecrypt_bytes` and `unseal_bytes`.\n- Improved documentation and comments throughout the affected modules for better understanding and maintainability.",
          "timestamp": "2026-07-16T10:17:21-04:00",
          "tree_id": "768c2fff99bc7f1aca0e3b88afca2954905549c3",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/2dda0cc7e98398f857d56175321e6d0854c7858e"
        },
        "date": 1784211660015,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 73175,
            "range": "± 408",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1057480,
            "range": "± 113901",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 115707961,
            "range": "± 407620",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 119257,
            "range": "± 816",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1076276,
            "range": "± 14698",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 104262798,
            "range": "± 1419654",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74276,
            "range": "± 1328",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1102240,
            "range": "± 9257",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111704683,
            "range": "± 252618",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 119852,
            "range": "± 1310",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1147692,
            "range": "± 54208",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111913321,
            "range": "± 360265",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53215,
            "range": "± 1051",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "45fad6c25b144d3fa8dd5a882ffdddf378341619",
          "message": "chore: bump version to 4.3.1",
          "timestamp": "2026-07-16T10:35:45-04:00",
          "tree_id": "5c8e7827967ba7b5b22b7cfdede4ea6ccab50dc1",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/45fad6c25b144d3fa8dd5a882ffdddf378341619"
        },
        "date": 1784212768850,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66039,
            "range": "± 246",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 957041,
            "range": "± 13929",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 104628583,
            "range": "± 1889633",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108827,
            "range": "± 717",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 971228,
            "range": "± 2517",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 92731197,
            "range": "± 168484",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 67123,
            "range": "± 358",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 967091,
            "range": "± 1978",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 98542269,
            "range": "± 209330",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 110016,
            "range": "± 614",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1018763,
            "range": "± 4567",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 98453860,
            "range": "± 819727",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48075,
            "range": "± 1341",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "fe2eaf7f25cdc03252c431f9decfadaa2168d08b",
          "message": "fix(release): repair broken v4.3.1 native packaging steps\n\n- cargo-deb/cargo-generate-rpm asset paths hardcoded the target triple:\n  \"../target/release/pqfile\" only auto-retargets to the per-triple dir\n  when the path starts with exactly \"target/release/\", and the \"../\"\n  prefix a workspace member's Cargo.toml needs breaks that match, so\n  `cargo deb --target ... --no-build` couldn't find the PGO-built binary.\n- create-dmg has no --no-code-sign flag; it only signs when --codesign\n  <identity> is explicitly passed, so the unsigned output we want needs\n  no flag at all. The bogus flag made every macOS DMG build fail.\n\nBoth were caught by the v4.3.1 release run.",
          "timestamp": "2026-07-16T10:55:22-04:00",
          "tree_id": "b19430f58078839b195859f6afd63ea853a77564",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/fe2eaf7f25cdc03252c431f9decfadaa2168d08b"
        },
        "date": 1784213960651,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66825,
            "range": "± 351",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 958869,
            "range": "± 3163",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105707412,
            "range": "± 591730",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108917,
            "range": "± 737",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 978122,
            "range": "± 4359",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93396371,
            "range": "± 340884",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 70481,
            "range": "± 2235",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 972530,
            "range": "± 5511",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99417123,
            "range": "± 1954263",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112039,
            "range": "± 997",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1019100,
            "range": "± 13071",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99457100,
            "range": "± 1613179",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48075,
            "range": "± 102",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "b4f857463d7c32ac6c6a6b5b78f84c9a527d6c32",
          "message": "fix(release): use cargo-deb/generate-rpm's magic target/release prefix\n\nMy first fix hardcoded the target triple into the asset paths, guessing\nthat was needed since \"../target/release/pqfile\" failed. Wrong guess:\ncargo-deb's own Cargo.toml validator rejects both the \"../\" prefix AND\na hardcoded triple, explicitly stating \"target/release\" is a special\nprefix it substitutes internally (workspace- and --target-aware).\ncargo-generate-rpm documents the identical convention. The correct\nfix is the literal string \"target/release/pqfile\", full stop.",
          "timestamp": "2026-07-16T11:10:36-04:00",
          "tree_id": "51f7a2e5412223e7983257f6f4d4fd53baa687a5",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/b4f857463d7c32ac6c6a6b5b78f84c9a527d6c32"
        },
        "date": 1784214876156,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 72165,
            "range": "± 1561",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1054105,
            "range": "± 7787",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 114822446,
            "range": "± 2700630",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 118291,
            "range": "± 1453",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1074857,
            "range": "± 6026",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103967763,
            "range": "± 174505",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74407,
            "range": "± 420",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1100499,
            "range": "± 10144",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111419995,
            "range": "± 1588537",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 122979,
            "range": "± 1591",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1151897,
            "range": "± 15457",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 111106228,
            "range": "± 161975",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53382,
            "range": "± 147",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "8015571437b6032b8d7b4e475fca7f4abf6d9747",
          "message": "fix(release): rename icon so linuxdeploy's AppImage build can find it\n\nlinuxdeploy deploys --icon-file under its own basename, so passing\npqfile-desktop/assets/icon.png deployed it as \"icon\", which didn't\nmatch the .desktop file's Icon=pqfile-desktop entry:\n\"ERROR: Could not find suitable icon for Icon entry: pqfile-desktop\".\nCopy the icon to pqfile-desktop.png before invoking linuxdeploy instead\nof renaming the Icon= entry to the generic \"icon\".",
          "timestamp": "2026-07-16T11:25:37-04:00",
          "tree_id": "a135011a0ccc94bdce5d96ff071604c4a70fb508",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/8015571437b6032b8d7b4e475fca7f4abf6d9747"
        },
        "date": 1784215784386,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67760,
            "range": "± 276",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 959900,
            "range": "± 2928",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106465513,
            "range": "± 1204663",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 108319,
            "range": "± 858",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 975896,
            "range": "± 10640",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93175319,
            "range": "± 370020",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68009,
            "range": "± 371",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 967558,
            "range": "± 3210",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99108155,
            "range": "± 2509254",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111662,
            "range": "± 827",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1020709,
            "range": "± 29678",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99354421,
            "range": "± 299310",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48494,
            "range": "± 319",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "a32fd1440cc0eabb3524de4e5dcae00620a80f49",
          "message": "chore(workflows): update rust-toolchain version and adjust supply-chain policies\n\n- Updated the `rust-toolchain` action to version `4cda84d5c5c54efe2404f9d843567869ab1699d4` across multiple workflow files, suppressing version mismatch warnings where necessary.\n- Modified `supply-chain/config.toml` to change `audit-as-crates-io` policy from `true` to `false` for both `pqfile` and `pqfile-cli`, reflecting updated auditing requirements.\n- Updated `supply-chain/imports.lock` to bump the version of `pqfile` and `pqfile-cli` to `4.3.1`, with new expiration dates.",
          "timestamp": "2026-07-17T14:31:41-04:00",
          "tree_id": "6a2a9b15b0533948daaf94675db15bbf14d03c29",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/a32fd1440cc0eabb3524de4e5dcae00620a80f49"
        },
        "date": 1784313333702,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66381,
            "range": "± 835",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 971277,
            "range": "± 5397",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105916780,
            "range": "± 249570",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 111590,
            "range": "± 766",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 992506,
            "range": "± 6889",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93383111,
            "range": "± 317473",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 70105,
            "range": "± 300",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 974643,
            "range": "± 2060",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 115441895,
            "range": "± 269620",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111891,
            "range": "± 2041",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1029065,
            "range": "± 3964",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99825759,
            "range": "± 196616",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48369,
            "range": "± 125",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "56499cbf46bca51137c1cd4d7c63626f0cc60bc0",
          "message": "fix(app): format import statements for consistency\n\n- Reformatted import statements in `app.rs` to ensure consistent styling and improve code readability.",
          "timestamp": "2026-07-17T14:38:23-04:00",
          "tree_id": "9109bffc358baec66754f0c08895d767df8fd7fc",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/56499cbf46bca51137c1cd4d7c63626f0cc60bc0"
        },
        "date": 1784313721010,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 72758,
            "range": "± 412",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1056529,
            "range": "± 3367",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 116618457,
            "range": "± 631414",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 119187,
            "range": "± 801",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1076510,
            "range": "± 13895",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 104404697,
            "range": "± 418642",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74125,
            "range": "± 678",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1104377,
            "range": "± 6668",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111966915,
            "range": "± 308962",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 120808,
            "range": "± 474",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1153042,
            "range": "± 6382",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 112085580,
            "range": "± 778700",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53527,
            "range": "± 207",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "37af3fe69bea415d9a5cad4e3e73276d3d847872",
          "message": "chore(deps): update dependencies and enhance documentation\n\n- Updated `Cargo.lock` to bump versions of several dependencies, including `thiserror` to 2.0.19, `anyhow` to 1.0.104, and `async-trait` to 0.1.91.\n- Modified the `syn` dependency version to 2.0.119 across multiple packages for consistency.\n- Enhanced the `README.md` with new sections for man page generation and update check functionality, detailing how to use the `check-update` feature.\n- Improved documentation in `BUILDING.md`, `QUICKSTART.md`, and `CHANGELOG.md` to reflect changes in CLI commands and packaging processes.\n- Added a new CI job for testing the `update-check` feature in both CLI and GUI workflows.",
          "timestamp": "2026-07-20T11:19:08-04:00",
          "tree_id": "c0c515d80abab61aa67ed8c1a67ff238c2384fd8",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/37af3fe69bea415d9a5cad4e3e73276d3d847872"
        },
        "date": 1784560986285,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 56348,
            "range": "± 553",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 823936,
            "range": "± 4099",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 92962219,
            "range": "± 1875124",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93468,
            "range": "± 667",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 840648,
            "range": "± 1615",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 82143334,
            "range": "± 956598",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 58129,
            "range": "± 841",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 847628,
            "range": "± 4054",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 86791481,
            "range": "± 284560",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 94959,
            "range": "± 368",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 883277,
            "range": "± 1034",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 86537085,
            "range": "± 344147",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41921,
            "range": "± 288",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "08a28ada4a6e798e67ff9e7771fcee1bfada9975",
          "message": "Revert \"fix(sonar): extend coverage exclusions to the split-out CLI command modules\"\n\nThis reverts commit d568c9310378f316f5df3a7cb544e8c2766c163b.",
          "timestamp": "2026-07-20T13:40:44-04:00",
          "tree_id": "c0c515d80abab61aa67ed8c1a67ff238c2384fd8",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/08a28ada4a6e798e67ff9e7771fcee1bfada9975"
        },
        "date": 1784569532576,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67482,
            "range": "± 1513",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 961945,
            "range": "± 4289",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 108680850,
            "range": "± 1856114",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110258,
            "range": "± 689",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 980235,
            "range": "± 3804",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 94027771,
            "range": "± 510233",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68913,
            "range": "± 452",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 974145,
            "range": "± 5245",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99454675,
            "range": "± 641100",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 110780,
            "range": "± 584",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1022385,
            "range": "± 10634",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100685407,
            "range": "± 1256174",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48156,
            "range": "± 153",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "5b64223cec3055f80f6f3d8393269d499a63ad97",
          "message": "chore(coverage): update sonar-project.properties to refine coverage exclusions\n\n- Expanded coverage exclusions in `sonar-project.properties` to include additional files in the `pqfile-cli/src` directory, specifically `interactive.rs`, `prompts.rs`, and all modules under `commands/`.\n- Clarified comments regarding the rationale for excluding certain files from coverage, emphasizing their integration testing instead of unit testing.",
          "timestamp": "2026-07-20T13:45:43-04:00",
          "tree_id": "f17009a3c8bb0217ec0defed12887de067efbb1c",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/5b64223cec3055f80f6f3d8393269d499a63ad97"
        },
        "date": 1784569781383,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67846,
            "range": "± 697",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 967085,
            "range": "± 8683",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106678733,
            "range": "± 249448",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 107703,
            "range": "± 663",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 970530,
            "range": "± 1852",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93312611,
            "range": "± 201132",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69653,
            "range": "± 492",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 969151,
            "range": "± 150147",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99426614,
            "range": "± 384529",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112970,
            "range": "± 456",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1181739,
            "range": "± 9444",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99225004,
            "range": "± 299518",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48342,
            "range": "± 148",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "1349a836deaad9b9001808f6dc0654c6a06b34cd",
          "message": "chore(deps): update dependencies and workflows\n\n- Bumped versions of several dependencies in `Cargo.lock`, including `clap` to 4.6.3, `glob` to 0.3.4, `libc` to 0.2.188, `tokio` to 1.53.1, `zerocopy` and `zerocopy-derive` to 0.8.55.\n- Updated GitHub workflows to use the latest versions of actions, including `actions/checkout` to v7.0.1 and `taiki-e/install-action` to v2.84.0.\n- Enhanced the `README.md` with new sections for parallel chunk verification in the `check` command.\n- Added a new workflow for feature checks to ensure off-by-default cargo features are compiled and tested regularly.",
          "timestamp": "2026-07-21T13:33:45-04:00",
          "tree_id": "d274abcb886eb5a5f336a0277026cbde6cc2cf9a",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/1349a836deaad9b9001808f6dc0654c6a06b34cd"
        },
        "date": 1784655486237,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66818,
            "range": "± 617",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 965064,
            "range": "± 3887",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105842232,
            "range": "± 635325",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109723,
            "range": "± 2052",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 983009,
            "range": "± 3763",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93677233,
            "range": "± 331050",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 67948,
            "range": "± 338",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 970461,
            "range": "± 1909",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100903768,
            "range": "± 1943959",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112095,
            "range": "± 635",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1023010,
            "range": "± 11801",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99417722,
            "range": "± 458017",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48071,
            "range": "± 1761",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "49e4a39dd916c9f14f6896d0e9b0d227334d598c",
          "message": "chore: bump version to 4.3.2",
          "timestamp": "2026-07-21T13:54:48-04:00",
          "tree_id": "bed364db685022994fb7ad30ab4045659f3b0365",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/49e4a39dd916c9f14f6896d0e9b0d227334d598c"
        },
        "date": 1784656713254,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 68956,
            "range": "± 2781",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 964843,
            "range": "± 3513",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106594423,
            "range": "± 640849",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109431,
            "range": "± 1639",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 977585,
            "range": "± 6789",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93845583,
            "range": "± 1380875",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69372,
            "range": "± 600",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 971314,
            "range": "± 5311",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100903659,
            "range": "± 664611",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 113847,
            "range": "± 689",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1026161,
            "range": "± 11671",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101491778,
            "range": "± 306552",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48109,
            "range": "± 235",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "8a1171560e86ab3a834057fbf41554ced3b526a6",
          "message": "feat: add forward error correction, resumable encryption, and audit logging features\n\n- Introduced `--fec` option for forward error correction using Reed-Solomon, allowing recovery from bit rot in cold storage.\n- Added `--resume` functionality for encryption, enabling continuation from the last checkpoint without restarting.\n- Implemented an encrypted, signed, hash-chained audit log for encrypt/decrypt operations, enhancing traceability and security.\n- Updated documentation to reflect new features and usage instructions, including changes in `README.md`, `CHANGELOG.md`, and `ROADMAP.md`.\n- Added new error codes for handling specific cases related to the new features.",
          "timestamp": "2026-07-22T11:09:09-04:00",
          "tree_id": "423f4972c24f2d098488a7898a340ba788257ace",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/8a1171560e86ab3a834057fbf41554ced3b526a6"
        },
        "date": 1784733169959,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 43539,
            "range": "± 640",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 828669,
            "range": "± 37164",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 132017007,
            "range": "± 5184547",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 72120,
            "range": "± 2976",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 832687,
            "range": "± 39200",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 106420101,
            "range": "± 6268530",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 47442,
            "range": "± 3379",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 833776,
            "range": "± 40562",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100224340,
            "range": "± 5120499",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 74401,
            "range": "± 1536",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 858589,
            "range": "± 8916",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 97044461,
            "range": "± 476368",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 34865,
            "range": "± 134",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "45be1ae332c498b5a20d4d5cf4382edd08c63e19",
          "message": "chore(deps): update dependencies and enhance UI features\n\n- Updated `Cargo.lock` to bump versions of several dependencies, including `clap` to 4.6.4, `libc` to 0.2.189, and `quick-xml` to 0.41.0.\n- Introduced a command palette feature for easier navigation between tabs, accessible via Ctrl/Cmd+K.\n- Added toast notifications for success and error messages during encryption and decryption processes.\n- Enhanced settings to allow users to customize the UI scale and accent color, improving accessibility and user experience.\n- Cleaned up the `deny.toml` file by removing outdated advisories related to `quick-xml` and `foreign-types-macros`.",
          "timestamp": "2026-07-23T09:18:22-04:00",
          "tree_id": "f11802a9c900dd4de511198f7f7b65769002bac5",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/45be1ae332c498b5a20d4d5cf4382edd08c63e19"
        },
        "date": 1784812950271,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66187,
            "range": "± 1426",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 978267,
            "range": "± 3673",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106995061,
            "range": "± 395869",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110233,
            "range": "± 486",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 990514,
            "range": "± 17254",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93985871,
            "range": "± 295190",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 67914,
            "range": "± 238",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 973501,
            "range": "± 2683",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99891612,
            "range": "± 458424",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 114029,
            "range": "± 669",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1037235,
            "range": "± 12755",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101616552,
            "range": "± 583876",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48334,
            "range": "± 180",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "45be1ae332c498b5a20d4d5cf4382edd08c63e19",
          "message": "chore(deps): update dependencies and enhance UI features\n\n- Updated `Cargo.lock` to bump versions of several dependencies, including `clap` to 4.6.4, `libc` to 0.2.189, and `quick-xml` to 0.41.0.\n- Introduced a command palette feature for easier navigation between tabs, accessible via Ctrl/Cmd+K.\n- Added toast notifications for success and error messages during encryption and decryption processes.\n- Enhanced settings to allow users to customize the UI scale and accent color, improving accessibility and user experience.\n- Cleaned up the `deny.toml` file by removing outdated advisories related to `quick-xml` and `foreign-types-macros`.",
          "timestamp": "2026-07-23T09:18:22-04:00",
          "tree_id": "f11802a9c900dd4de511198f7f7b65769002bac5",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/45be1ae332c498b5a20d4d5cf4382edd08c63e19"
        },
        "date": 1784813576482,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66386,
            "range": "± 377",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 981189,
            "range": "± 10693",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106197739,
            "range": "± 410013",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110259,
            "range": "± 1412",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 995899,
            "range": "± 7272",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93728449,
            "range": "± 1235035",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69833,
            "range": "± 292",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 975942,
            "range": "± 2330",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99717825,
            "range": "± 198173",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 113979,
            "range": "± 562",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1028333,
            "range": "± 17045",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99509554,
            "range": "± 629429",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48479,
            "range": "± 140",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "24051ee117f50cc96396ba6e2cb3003fafbef341",
          "message": "chore(ci): update CI workflow to change fail-on-alert behavior\n\n- Modified the `fail-on-alert` setting in the CI workflow to `false`, allowing the job to serve as a trend/comment without blocking merges based on alert thresholds.\n- Added detailed comments explaining the rationale behind this change and the job's purpose in monitoring performance trends.",
          "timestamp": "2026-07-23T09:43:03-04:00",
          "tree_id": "ddda05ce38b334eda5834b30b8e97b498116c2b2",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/24051ee117f50cc96396ba6e2cb3003fafbef341"
        },
        "date": 1784814448589,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67807,
            "range": "± 472",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 967476,
            "range": "± 6014",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106206005,
            "range": "± 832324",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 111711,
            "range": "± 569",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 987919,
            "range": "± 3505",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93705550,
            "range": "± 1082464",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69697,
            "range": "± 405",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 971863,
            "range": "± 11833",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 98997152,
            "range": "± 202143",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112572,
            "range": "± 474",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1032565,
            "range": "± 17972",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99819121,
            "range": "± 210621",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48421,
            "range": "± 170",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "91914271282498f530d85699e38ab4d1f6e3d911",
          "message": "fix: avoid gitleaks false positive on ChaCha20-Poly1305 in binding READMEs\n\n\"key encapsulation, ChaCha20-Poly1305 authenticated\" tripped gitleaks'\ngeneric-api-key rule (comma before a mixed-case/digit/hyphen token reads\nlike a key=value assignment to its entropy heuristic) in all three new\nbinding READMEs, failing CI. Reworded to \"with\" instead of a comma; the\nidentical phrase in the main README.md was never affected because its\nsurrounding sentence structure doesn't trigger the same pattern.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-24T11:34:30-04:00",
          "tree_id": "44625d7bc892bce11f081fac09e415f4a5cd6807",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/91914271282498f530d85699e38ab4d1f6e3d911"
        },
        "date": 1784907520307,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66137,
            "range": "± 878",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 975587,
            "range": "± 4575",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107939595,
            "range": "± 401618",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109027,
            "range": "± 541",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 999885,
            "range": "± 11368",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 94320800,
            "range": "± 868285",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68507,
            "range": "± 385",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 979730,
            "range": "± 3178",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100651971,
            "range": "± 1643659",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 111780,
            "range": "± 531",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1047131,
            "range": "± 11454",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101551594,
            "range": "± 717420",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48450,
            "range": "± 951",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "a3c06c76cd29092116582072a4619002eb37a293",
          "message": "fix: rename npm package to @dangel34/pqfile, fix missing root publish step\n\nThe unscoped name \"pqfile\" was rejected by npm as too similar to the\nexisting \"vfile\" package, and separately the platform-specific package\n\"pqfile-win32-x64-msvc\" was rejected by npm's spam-detection heuristic.\nRenaming to the scope-qualified @dangel34/pqfile (npm's own suggested\nremedy) resolved both. publishConfig.access is set to \"public\" so the\nscoped package still defaults to public.\n\nAlso fixes a real gap in publish-node.yml found while doing the manual\nbootstrap publish: napi prepublish only ever publishes the per-platform\npackages in its internal loop (confirmed by reading @napi-rs/cli's\nsource) - it never runs npm publish for the root package itself. Every\nfuture automated release would have shipped new platform binaries while\nsilently never updating the root package. Added an explicit npm publish\nstep after napi prepublish.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-24T12:05:24-04:00",
          "tree_id": "af074222ff6ae37ad5c02da4fbcaaafb078dd5e6",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/a3c06c76cd29092116582072a4619002eb37a293"
        },
        "date": 1784909354080,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 56546,
            "range": "± 561",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 825596,
            "range": "± 5648",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 91866625,
            "range": "± 152324",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93904,
            "range": "± 377",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 838872,
            "range": "± 1642",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 81980425,
            "range": "± 133566",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 57297,
            "range": "± 393",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 847997,
            "range": "± 2334",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 87023939,
            "range": "± 1748925",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 93501,
            "range": "± 516",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 882640,
            "range": "± 2289",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 86142822,
            "range": "± 333432",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41915,
            "range": "± 1218",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "6010058c632db47c56a74487a5e530e6abd1c54b",
          "message": "chore: bump version to 4.3.3",
          "timestamp": "2026-07-24T12:39:55-04:00",
          "tree_id": "c08f5dab3701b4791ea6aa8dcad078192bc107a1",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/6010058c632db47c56a74487a5e530e6abd1c54b"
        },
        "date": 1784911464769,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67552,
            "range": "± 427",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 974565,
            "range": "± 5343",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107705072,
            "range": "± 994028",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 110985,
            "range": "± 662",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1000563,
            "range": "± 35137",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 94710650,
            "range": "± 367143",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69369,
            "range": "± 559",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 983295,
            "range": "± 3210",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 101395677,
            "range": "± 1531281",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 113645,
            "range": "± 4987",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1038960,
            "range": "± 12482",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101981479,
            "range": "± 363569",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48296,
            "range": "± 138",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "ce17e2d176759d4fc7f0e217cc365f97b054f4d8",
          "message": "fix: add workflow_dispatch to publish-python.yml for manual re-runs\n\nThe v4.3.3 release-published event fired this workflow for the first\ntime, but it failed with startup_failure: a newly-added workflow file\nis disabled by default until a maintainer enables it in the Actions\ntab, and a startup_failure run cannot be retried via `gh run rerun`\n(GitHub rejects it outright) or by re-firing the same release event.\n\nAdds a workflow_dispatch trigger with a required `tag` input so an\nalready-published release can be published to PyPI manually without\nneeding to unpublish/republish the GitHub release.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-24T13:01:48-04:00",
          "tree_id": "fa9fc9196d9ddc1885a54a264372b32e13b74e11",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/ce17e2d176759d4fc7f0e217cc365f97b054f4d8"
        },
        "date": 1784912859643,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67410,
            "range": "± 438",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 982418,
            "range": "± 2629",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 107163647,
            "range": "± 419890",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109747,
            "range": "± 931",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 988763,
            "range": "± 6893",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93676686,
            "range": "± 306117",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68756,
            "range": "± 271",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 974321,
            "range": "± 13335",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99611844,
            "range": "± 246546",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 113263,
            "range": "± 1011",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1039363,
            "range": "± 24117",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100541157,
            "range": "± 653609",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48281,
            "range": "± 177",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "5adc2266fce840642acfb61df6caa213982a30f7",
          "message": "docs: update all bindings docs to reflect confirmed live PyPI/npm publishes\n\nMultiple docs still said publishing was \"scaffolding, not yet functional\"\nor \"has never run\" - true when originally written, false since v4.3.3\nactually published successfully to both registries. Updated:\n\n- pqfile-python/README.md, pqfile-node/README.md: real install\n  instructions (pip install pqfile / npm install @dangel34/pqfile)\n  instead of \"build from source until published\"\n- Root README.md: same, plus links to the live package pages\n- docs/ROADMAP.md item 7: appended confirmation that both registries\n  are live end-to-end, plus the workflow_dispatch and Actions\n  allow-list fixes that got there\n- docs/CHANGELOG.md: new [Unreleased] entry for the same (these fixes\n  landed after the v4.3.3 tag, so they're not part of that release)\n- publish-node.yml / publish-python.yml header comments: no longer\n  claim the workflows have never run\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-27T08:26:42-04:00",
          "tree_id": "a584b833e431e36cdfb8bff4e48950399d81f760",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/5adc2266fce840642acfb61df6caa213982a30f7"
        },
        "date": 1785155448328,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 67371,
            "range": "± 845",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 973951,
            "range": "± 17860",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105859718,
            "range": "± 1631789",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 113812,
            "range": "± 636",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1000358,
            "range": "± 14282",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93708605,
            "range": "± 1465913",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68552,
            "range": "± 554",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 975881,
            "range": "± 7396",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99822935,
            "range": "± 480335",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112232,
            "range": "± 581",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1036883,
            "range": "± 10779",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 101299315,
            "range": "± 417744",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48293,
            "range": "± 834",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "5c733a2030a90036693862c000a45755b30e41b3",
          "message": "fix: harden npm install steps per SonarQube findings\n\nSonarQube flagged every `npm install` in ci.yml and publish-node.yml for\ntwo things: omitting --ignore-scripts (lets lifecycle scripts run during\ninstall) and not locking resolved versions (npm install can silently\nupdate the lockfile; npm ci fails instead if it's out of sync).\n\nSwitched all three to `npm ci --ignore-scripts`, and added\n--ignore-scripts to the npm@12.0.1 self-update in publish-node.yml too.\nVerified --ignore-scripts is safe here: zero packages in the whole\ndependency tree (just @napi-rs/cli) have an install-time lifecycle\nscript, confirmed via package-lock.json's hasInstallScript markers.\n\nRegenerating the lockfile to actually satisfy `npm ci`'s stricter sync\ncheck surfaced a pre-existing drift in pqfile-node/package-lock.json's\noptionalDependencies (unrelated to this fix - some of the four platform\npackages don't exist on npm yet). Re-verified build + all 9 tests pass\nafter the fix.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-27T08:41:47-04:00",
          "tree_id": "ac4009213b85ba8b426b34dbc8ec5d87e352faa7",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/5c733a2030a90036693862c000a45755b30e41b3"
        },
        "date": 1785156316636,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 62130,
            "range": "± 438",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1052341,
            "range": "± 36128",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 135185908,
            "range": "± 574468",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 103095,
            "range": "± 410",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1024784,
            "range": "± 30311",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 111315334,
            "range": "± 392623",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 64383,
            "range": "± 772",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1021602,
            "range": "± 18234",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 115739647,
            "range": "± 500378",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 106750,
            "range": "± 730",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1072471,
            "range": "± 8324",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 115029817,
            "range": "± 899231",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 49048,
            "range": "± 125",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "861bef9931c4544cd5fb8ebb935c0fa0262107ed",
          "message": "fix: harden pip/cargo commands per additional SonarQube findings\n\nSonarQube flagged the bindings-python job's `pip install maturin pytest`\n(floating versions, and no --only-binary :all: so pip could fall back to\nbuilding a source distribution and running its setup.py/build backend)\nand the bindings-mobile job's `cargo build`/`cargo run` calls (no\n--locked, so a Cargo.lock drift could silently re-resolve dependencies).\n\nPinned maturin==1.14.1 and pytest==9.1.1 (current latest, both ship\nmanylinux/universal wheels) with --only-binary \":all:\" - quoted because\na bare `:all:` in a single-line `run:` value trips YAML's colon parsing\n(\"mapping values are not allowed here\"). Added --locked to every cargo\ninvocation in the bindings-mobile job.\n\nRegenerating pqfile-mobile/Cargo.lock to actually satisfy --locked\nsurfaced the same version-bump drift already fixed in pqfile-node's\nlockfile (pqfile 4.3.2 -> 4.3.3). Verified locally: the exact pip\ncommand installs cleanly wheel-only, and pqfile-mobile's cargo\ntest/build --locked all still pass (7 tests).\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-07-27T09:27:10-04:00",
          "tree_id": "608050067c6ca52d303c4ca812a5d4e959f6b231",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/861bef9931c4544cd5fb8ebb935c0fa0262107ed"
        },
        "date": 1785159043053,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 71743,
            "range": "± 1244",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1054564,
            "range": "± 4931",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 113552015,
            "range": "± 2159620",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 119770,
            "range": "± 696",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1077430,
            "range": "± 6268",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103133266,
            "range": "± 2138102",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74097,
            "range": "± 341",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1101772,
            "range": "± 6482",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 110572714,
            "range": "± 167526",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 126134,
            "range": "± 789",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1157626,
            "range": "± 9564",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 110396043,
            "range": "± 1473251",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53557,
            "range": "± 976",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "3ec7b48def2cad9e8e0e62d5e05fbd4116b59010",
          "message": "chore(deps): update dependency versions in Cargo.lock and config.toml\n\nBumped versions for several dependencies in Cargo.lock, including `aes` (0.9.2), `cc` (1.4.0), `either` (1.17.0), `event-listener` (5.4.2), `jiff` (0.2.35), and `jiff-static` (0.2.35). Updated the corresponding version in supply-chain/config.toml to reflect these changes. Additionally, updated the `pqfile` version in pqfile-python/Cargo.lock from 4.3.2 to 4.3.3. This ensures compatibility with the latest features and security improvements.",
          "timestamp": "2026-07-27T09:44:16-04:00",
          "tree_id": "cd4c470cd9fa3262fd8276d16b792186984ccefc",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/3ec7b48def2cad9e8e0e62d5e05fbd4116b59010"
        },
        "date": 1785160088014,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 72960,
            "range": "± 3334",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1053961,
            "range": "± 11878",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 112939810,
            "range": "± 219601",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 122690,
            "range": "± 477",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1079794,
            "range": "± 9566",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 103608233,
            "range": "± 487949",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 74232,
            "range": "± 7203",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1101895,
            "range": "± 15328",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 111706822,
            "range": "± 1111668",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 121214,
            "range": "± 1911",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1150124,
            "range": "± 10927",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 110981777,
            "range": "± 643729",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 53228,
            "range": "± 90",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "7688f423f24a9d6d52359348482cc940f51f74cb",
          "message": "chore(deps): update trusted criteria and dependency versions in audits.toml and config.toml\n\nAdded new trusted criteria for `displaydoc`, `http`, and `tokio-macros` in audits.toml, specifying user IDs and date ranges. Updated versions for several exemptions in config.toml, including `clang-sys` (1.9.1), `enum-ordinalize` (4.4.2), `rustls` (0.23.43), and `schemars` (1.2.2). Also removed deprecated entries for `displaydoc` and `http`. Updated publisher versions in imports.lock for `clap_complete` (4.6.8), `displaydoc` (0.2.7), `http` (1.5.0), and `tokio-macros` (2.7.2) to ensure compatibility with the latest features.",
          "timestamp": "2026-07-30T09:26:01-04:00",
          "tree_id": "dee212d9b30c6cb8d32ecad3b03f620358e1f83b",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/7688f423f24a9d6d52359348482cc940f51f74cb"
        },
        "date": 1785418189078,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66523,
            "range": "± 795",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 965017,
            "range": "± 14688",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 106577144,
            "range": "± 269257",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 109583,
            "range": "± 1938",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 981284,
            "range": "± 21362",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93560548,
            "range": "± 1729938",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 68843,
            "range": "± 415",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 975679,
            "range": "± 9803",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 99928414,
            "range": "± 481410",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 112046,
            "range": "± 618",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1023380,
            "range": "± 6707",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 99354935,
            "range": "± 459858",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48266,
            "range": "± 1372",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "6012b3e871741a04df953f120588857c7fb10af6",
          "message": "fix: sync lockfiles in workspace-excluded crates after dep bump\n\npqfile-mobile, fuzz, pqfile-node, and pqfile-python each carry their own\nCargo.lock (excluded from the main workspace) and had drifted out of\nsync with pqfile's Cargo.toml after the pem 3->4 bump, breaking CI's\n--locked invocations (e.g. bindings-mobile's `cargo test --release\n--locked`). Also picks up cargo-vet's auto-pruned stale exemption\nentries for the old dependency versions.",
          "timestamp": "2026-08-03T10:03:55-04:00",
          "tree_id": "28d550dc08655c5d569af75dd57e4d59e3f0c2c8",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/6012b3e871741a04df953f120588857c7fb10af6"
        },
        "date": 1785766113109,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 61456,
            "range": "± 737",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1038135,
            "range": "± 10200",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 132632522,
            "range": "± 1553060",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 102166,
            "range": "± 486",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1009952,
            "range": "± 10378",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 110374423,
            "range": "± 411559",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 64365,
            "range": "± 242",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1015259,
            "range": "± 11063",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 114898926,
            "range": "± 552005",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 105013,
            "range": "± 2721",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1062718,
            "range": "± 10340",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 113536023,
            "range": "± 500239",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 49031,
            "range": "± 243",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "2b8e8678abe89757d44cfa2ffa509e6e5979aa53",
          "message": "chore(deps): update dependency versions and refresh GitHub Actions pins\n\nBumped several dependencies across the project, including `aes` (0.9.2 -> 0.9.3), `aes-gcm` (0.11.0 -> 0.11.1), `eframe` (0.35 -> 0.36), and others. Updated the `cpufeatures` version from 0.3.0 to 0.3.1. Additionally, refreshed GitHub Actions pins for `dtolnay/rust-toolchain` and `taiki-e/install-action` to their latest stable releases. This ensures compatibility with the latest features and security improvements across the project.",
          "timestamp": "2026-08-30T13:44:31-04:00",
          "tree_id": "6c199006302769e5c349f8f97bba016a487f28ba",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/2b8e8678abe89757d44cfa2ffa509e6e5979aa53"
        },
        "date": 1788112110226,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 57778,
            "range": "± 471",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 825745,
            "range": "± 17712",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 93047925,
            "range": "± 983943",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 93621,
            "range": "± 965",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 840822,
            "range": "± 2187",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 82074277,
            "range": "± 4498795",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 57391,
            "range": "± 1076",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 848350,
            "range": "± 2966",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 86795867,
            "range": "± 218522",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 95174,
            "range": "± 559",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 885104,
            "range": "± 12966",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 86496503,
            "range": "± 2342106",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41918,
            "range": "± 277",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "ed76beb28e58df711e0687d0713267e02ccc8915",
          "message": "fix: simplify assertion in test for private key content\n\nThis commit refines the assertion in the test case within `fsutil.rs` by removing unnecessary line breaks, enhancing readability while ensuring the test still verifies the correct private key content and file permissions.",
          "timestamp": "2026-08-30T14:48:57-04:00",
          "tree_id": "7e86fa811946c87ed977132541a10426b3d75d21",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/ed76beb28e58df711e0687d0713267e02ccc8915"
        },
        "date": 1788115967975,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 50625,
            "range": "± 256",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 948706,
            "range": "± 15611",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 118713089,
            "range": "± 2090505",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 85193,
            "range": "± 263",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 929007,
            "range": "± 22227",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 98549521,
            "range": "± 3056155",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 54093,
            "range": "± 381",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 942727,
            "range": "± 9092",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 107862645,
            "range": "± 1390882",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 88148,
            "range": "± 1436",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 981790,
            "range": "± 6985",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 107557839,
            "range": "± 986940",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41188,
            "range": "± 250",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "6aa46cf6cf4dd712475c73731d7a16cb78dd4ceb",
          "message": "chore: update pqfile version to 4.3.4 in all Cargo.lock files",
          "timestamp": "2026-08-30T15:07:19-04:00",
          "tree_id": "d9dc965e973afcff280d602022f6661146b5543d",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/6aa46cf6cf4dd712475c73731d7a16cb78dd4ceb"
        },
        "date": 1788117050577,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 66977,
            "range": "± 319",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 966200,
            "range": "± 2919",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 105562526,
            "range": "± 1479296",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 113856,
            "range": "± 492",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 994055,
            "range": "± 47960",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 93589830,
            "range": "± 318450",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 69868,
            "range": "± 367",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 986575,
            "range": "± 6396",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 100798273,
            "range": "± 1426950",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 113822,
            "range": "± 654",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1034514,
            "range": "± 6800",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 100296831,
            "range": "± 1656260",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 48409,
            "range": "± 118",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "5482fb2dcbb2591644fc514e108bb0b4b23923f1",
          "message": "fix(release): ship language bindings with every release\n\nThe Python/Node/mobile bindings were stuck at 0.1.0, so the v4.3.4 publish\nruns skipped a version that already existed and the 4.3.4 binding fix never\nreached PyPI or npm.\n\n- Version the bindings in lockstep with the core crate. bump-version.ps1\n  now bumps every binding manifest, pqfile-node's optionalDependencies pins\n  and index.js version checks, package-lock.json, and all four\n  workspace-excluded Cargo.lock files\n- release.yml's version gate covers the binding manifests; publish-python\n  and publish-node fail loudly on a tag/manifest mismatch\n- publish-node.yml still used @napi-rs/cli 2.x commands and the napi.triples\n  config, all removed in the 3.x CLI, so it could never have published.\n  Migrate to napi.targets + create-npm-dirs/artifacts and a per-package\n  npm publish loop that skips never-bootstrapped platform packages with\n  a warning\n- Regenerate index.js/index.d.ts with @napi-rs/cli 3.10.5\n- Document the binding release flow in RELEASING.md and the node README;\n  mark roadmap item 1 shipped",
          "timestamp": "2026-09-26T14:15:59-04:00",
          "tree_id": "9f2ce7693f268799e6dd2eb27040f1787d19494d",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/5482fb2dcbb2591644fc514e108bb0b4b23923f1"
        },
        "date": 1790446800503,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 57056,
            "range": "± 302",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 823419,
            "range": "± 14731",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 91618228,
            "range": "± 245197",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 92093,
            "range": "± 1200",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 841722,
            "range": "± 1339",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 81719381,
            "range": "± 157816",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 57133,
            "range": "± 239",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 847189,
            "range": "± 1139",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 86048696,
            "range": "± 149129",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 94114,
            "range": "± 532",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 884227,
            "range": "± 1251",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 85850632,
            "range": "± 184006",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 41684,
            "range": "± 272",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "063e88b4da2f967c48686a7f852d6ff4d4d06add",
          "message": "chore: bump version to 4.3.5",
          "timestamp": "2026-09-26T14:34:35-04:00",
          "tree_id": "4577880f9a4dfee2b04b5552aac59038cd7b0ab2",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/063e88b4da2f967c48686a7f852d6ff4d4d06add"
        },
        "date": 1790447921357,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 61807,
            "range": "± 305",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1040772,
            "range": "± 33507",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 133749474,
            "range": "± 405159",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 103664,
            "range": "± 373",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1020329,
            "range": "± 10412",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 110302094,
            "range": "± 592437",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 63617,
            "range": "± 278",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1024730,
            "range": "± 6786",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 115356903,
            "range": "± 446202",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 107054,
            "range": "± 749",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1075159,
            "range": "± 20968",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 114347652,
            "range": "± 779223",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 49287,
            "range": "± 253",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "fc2096016a3b1af74f387d18d063419441d1707f",
          "message": "chore(deps): update dependencies and GitHub Actions pins\n\n- Bumped `eframe` from 0.36 to 0.37, reflecting changes in `egui` with the renaming of `WidgetType` to `Role`.\n- Updated `libcrux-ml-kem` from 0.0.10 to 0.0.11.\n- Incremented various dependencies across the project, including `zstd` (0.13 to 0.14), `pyo3` (0.29 to 0.30), and others.\n- Refreshed GitHub Actions pins for `taiki-e/install-action`, `SonarSource/sonarqube-scan-action`, and others to their latest versions.\n- Addressed security advisories and updated `deny.toml` to ignore unmaintained crates until upstream dependencies are updated.",
          "timestamp": "2026-10-20T10:13:00-04:00",
          "tree_id": "615453c3df9956befeeea41c9e6ee96e57eba36a",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/fc2096016a3b1af74f387d18d063419441d1707f"
        },
        "date": 1792505812032,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 51616,
            "range": "± 1036",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 820652,
            "range": "± 2043",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 92805064,
            "range": "± 908704",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 82599,
            "range": "± 588",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 828559,
            "range": "± 5126",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 82004075,
            "range": "± 104949",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 51583,
            "range": "± 186",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 842268,
            "range": "± 19572",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 87816727,
            "range": "± 395788",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 83495,
            "range": "± 824",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 874620,
            "range": "± 1739",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 87106996,
            "range": "± 219821",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 36790,
            "range": "± 170",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "8c277ff3bbde06eb369526605578cdcd6ec0241a",
          "message": "chore(deps): update dependencies and GitHub Actions configurations\n\n- Bumped several dependencies, including `accesskit` (0.25.1 to 0.25.2), `accesskit_atspi_common` (0.21.0 to 0.21.1), and others across the project.\n- Updated `eframe` from 0.37 to 0.38 to reflect changes in `egui`.\n- Refreshed GitHub Actions pins for `cargo-deny-action`, `rust-toolchain`, and `install-action` to their latest versions.\n- Addressed security advisories and improved documentation regarding file extraction and decryption processes.",
          "timestamp": "2026-12-03T15:07:35-05:00",
          "tree_id": "ccee52d7598dc10ef8291664a3f80cf55fb22a31",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/8c277ff3bbde06eb369526605578cdcd6ec0241a"
        },
        "date": 1796328726437,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 70618,
            "range": "± 404",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 911791,
            "range": "± 2550",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 176278166,
            "range": "± 3188901",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 139340,
            "range": "± 570",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 939265,
            "range": "± 4264",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 135051079,
            "range": "± 1335589",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 73154,
            "range": "± 305",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 914405,
            "range": "± 2661",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 124330477,
            "range": "± 645895",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 141820,
            "range": "± 865",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 985421,
            "range": "± 3634",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 122432664,
            "range": "± 321070",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 59709,
            "range": "± 214",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "11d7c3235096e60af2a8a36e3a762f2668fd6eef",
          "message": "chore: bump version to 4.4.0",
          "timestamp": "2026-12-03T15:24:14-05:00",
          "tree_id": "4c95768c0be77f507b67d25762bd6eac0b4f3f47",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/11d7c3235096e60af2a8a36e3a762f2668fd6eef"
        },
        "date": 1796329672385,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 124174,
            "range": "± 1375",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 1026243,
            "range": "± 6999",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 204587331,
            "range": "± 1629529",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 237619,
            "range": "± 4282",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 1110109,
            "range": "± 11644",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 142762374,
            "range": "± 1428725",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 126726,
            "range": "± 1324",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 1026821,
            "range": "± 8479",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 140474500,
            "range": "± 1184862",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 239188,
            "range": "± 1017",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 1141256,
            "range": "± 7356",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 139862233,
            "range": "± 753060",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 90734,
            "range": "± 409",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "f1df038921e1660bf1edc69e343996579e946fd4",
          "message": "fix(pqfile): exclude proptest dependency for wasm32 targets\n\nWrap property tests in `secret_pem.rs` with `#[cfg(not(target_arch = \"wasm32\"))]` to fix building for WebAssembly.",
          "timestamp": "2026-12-14T15:12:27-05:00",
          "tree_id": "568e862cc3ea9db6ce1f4bd87a3751293d3ced1f",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/f1df038921e1660bf1edc69e343996579e946fd4"
        },
        "date": 1797279410106,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 24321,
            "range": "± 745",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 910888,
            "range": "± 17602",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 177133966,
            "range": "± 6683549",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 33102,
            "range": "± 915",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 895447,
            "range": "± 60431",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 130743470,
            "range": "± 6888386",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 24974,
            "range": "± 745",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 904257,
            "range": "± 16319",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 128286162,
            "range": "± 1676261",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 32488,
            "range": "± 343",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 909564,
            "range": "± 35275",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 125760721,
            "range": "± 3684132",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 10408,
            "range": "± 133",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "17b33d5a634b57097d5c1a144ed7c7bd8175327d",
          "message": "chore: bump version to 4.5.0",
          "timestamp": "2026-12-14T15:34:04-05:00",
          "tree_id": "533d68d39c3806e6bc3876dc32cb24c9d9be0b1a",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/17b33d5a634b57097d5c1a144ed7c7bd8175327d"
        },
        "date": 1797280750739,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 37762,
            "range": "± 263",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 933373,
            "range": "± 5879",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 204333666,
            "range": "± 4210555",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 48403,
            "range": "± 709",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 930079,
            "range": "± 6125",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 144825207,
            "range": "± 3110014",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 41396,
            "range": "± 1397",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 943106,
            "range": "± 4677",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 140769835,
            "range": "± 741909",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 48940,
            "range": "± 630",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 957308,
            "range": "± 8146",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 139826877,
            "range": "± 913086",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 17889,
            "range": "± 360",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "committer": {
            "email": "dma38091@protonmail.com",
            "name": "dangel34",
            "username": "dma38091"
          },
          "distinct": true,
          "id": "0e418a19992abc15075eb1330c51fa168eb14463",
          "message": "fix(ci, release): refine Rust toolchain component handling, lockfiles, and release docs\n\n- Remove lazy component installation from `rust-toolchain.toml` to prevent race conditions during parallel CI builds; explicitly request `clippy` where needed.\n- Update `pqfile-node/package-lock.json` with resolved optional platform dependencies.\n- Update version-bumping script and release documentation to clarify the post-publish npm lockfile refresh step.",
          "timestamp": "2026-12-15T12:31:03-05:00",
          "tree_id": "9cb3ac9e94544cbfccc15f11268230a2885cf08f",
          "url": "https://github.com/dangel34/PQ-File-Encryption/commit/0e418a19992abc15075eb1330c51fa168eb14463"
        },
        "date": 1797356105013,
        "tool": "cargo",
        "benches": [
          {
            "name": "encrypt_bytes/1024",
            "value": 29405,
            "range": "± 642",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/1048576",
            "value": 802805,
            "range": "± 9948",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_bytes/104857600",
            "value": 176886456,
            "range": "± 3470518",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1024",
            "value": 40081,
            "range": "± 623",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/1048576",
            "value": 786286,
            "range": "± 2176",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_bytes/104857600",
            "value": 122568083,
            "range": "± 1176101",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1024",
            "value": 33458,
            "range": "± 981",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/1048576",
            "value": 838698,
            "range": "± 4294",
            "unit": "ns/iter"
          },
          {
            "name": "encrypt_stream/104857600",
            "value": 127671065,
            "range": "± 2446135",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1024",
            "value": 40460,
            "range": "± 280",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/1048576",
            "value": 839224,
            "range": "± 4154",
            "unit": "ns/iter"
          },
          {
            "name": "decrypt_stream/104857600",
            "value": 124676997,
            "range": "± 1218641",
            "unit": "ns/iter"
          },
          {
            "name": "keygen",
            "value": 12894,
            "range": "± 86",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}