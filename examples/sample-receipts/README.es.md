# Recibos de ejemplo: una línea de crédito y un siniestro de auto

[Read in English](README.md)

Estos son recibos reales de la imagen publicada de Archytan Lite 2.11.0
(`ghcr.io/high-archytech-solutions/archytan-lite@sha256:edfde8d6457da01f0ed7f8fbc1b1be6e4fd537759234df6149a3c1950449752b`),
generados con [make-sample.sh](make-sample.sh) el 21 de diciembre de 2026.
Los agentes, el cliente, el siniestro y la supervisora son ficticios. Puedes
comprobar cada firma por tu cuenta, sin hablar con nosotros y sin correr el
gate.

## Qué pasó

| # | Quién pidió | Qué | Decisión |
|---|---|---|---|
| 1 | `credit-agent`, un agente de IA | Asignar la línea de crédito inicial de `customer-48213` | **ALLOW** |
| 2 | El mismo agente | Aumentar esa línea, algo que su rol no tiene permitido | **BLOCK** |
| 3 | `claims-agent`, un agente de IA | Pagar el siniestro de auto `AUTO-2026-1187` | **HOLD**: la política hace que esta acción espere a una supervisora de siniestros |
| 4 | `claims-supervisor`, con su propia credencial | Aprobar el pago | **ALLOW**, con el nombre `laura.mendez@insurer.example` |

La política detrás de estas decisiones es [policy.json](policy.json), de tres
reglas. El rol de cada agente sale de su credencial
([callers.json](callers.json) solo guarda hashes de las credenciales), así
que un agente no puede decir que tiene un rol que no tiene. El rechazo de la
fila 2 queda firmado y encadenado como cualquier otra decisión. Nada puede
actuar con el HOLD de la fila 3: el pago solo recibe su permiso de un solo
uso después de la aprobación de la fila 4.

## Qué dice un recibo

El recibo 4, la aprobación, tomado de [export/receipts.json](export/receipts.json):

```json
{
  "seq": 4,
  "action": "claim.pay",
  "resource_type": "claim",
  "resource_id": "AUTO-2026-1187",
  "actor_uid": "laura.mendez@insurer.example",
  "actor_role": "claims_supervisor",
  "caller_id": "claims-supervisor",
  "decision": "ALLOW",
  "idempotency_key": "hold:rcpt_205f0eaa30daf5dcd05e17b4945cdb44",
  "mode": "enforce",
  "policy_sha256": "166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c",
  "created_at": "2026-12-21T22:34:48.53760076Z",
  "signature": "9f458aa6164b69a1...",
  "chain_hash": "95728da71100a742..."
}
```

| Campo | Qué te dice |
|---|---|
| `action`, `resource_id` | Qué se decidió y sobre qué |
| `actor_uid`, `actor_role`, `caller_id` | Quién aprobó, con qué rol y con qué credencial |
| `decision`, `mode` | La respuesta y el modo del gate: `enforce` significa que la política se aplicó |
| `idempotency_key` | `hold:` y el id del recibo 3, el HOLD que esta aprobación resuelve |
| `policy_sha256` | El SHA-256 del archivo de política con el que se decidió |
| `signature` | La firma Ed25519 del gate sobre todo lo anterior |
| `chain_hash` | Une este recibo con el anterior, así que borrar o reordenar un recibo rompe todos los enlaces que siguen |

## Compruébalo tú

Necesitas Docker. Esto compila el verificador que viene con la exportación,
desde su código fuente, y lo corre en un contenedor de Go desechable:

```sh
git clone https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
cd archytan-lite-community/examples/sample-receipts
docker run --rm -v "$PWD/export:/x" -w /x/verifier golang:1.27.5-alpine \
  go run . --export .. --trusted-keys "$(cat public-key.txt)"
```

En Windows PowerShell, desde la misma carpeta:

```powershell
docker run --rm -v "${PWD}\export:/x" -w /x/verifier golang:1.27.5-alpine go run . --export .. --trusted-keys (Get-Content public-key.txt)
```

Si tienes Go 1.27 o más reciente, entra a `export/verifier` y corre
`go run . --export .. --trusted-keys <la llave de public-key.txt>`.

Deberías ver:

```text
manifest OK: signed by trusted key 7b1f563ca36669ef192b065b8971639db67f1d082f12a5004ad8fb1b5d5f11d4
  exported 2026-12-21T22:34:49Z from urn:archytan-lite:instance:sample
  declared mode: enforce; declared caller identity: bound
  policy file SHA-256 at export: 166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c
receipts OK: receipts.json is the file the manifest describes
chain OK: 4 receipt(s) verified, unbroken from genesis; count and chain tip match the manifest
  decisions: ALLOW 2, BLOCK 1, HOLD 1
  receipt versions: v1 0, v2 4
  decided under policy 166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c: ALLOW 2, BLOCK 1, HOLD 1
checkpoints: none in this export
```

El hash del archivo de política coincide con el que nombra cada recibo:
`sha256sum policy.json`, o `(Get-FileHash policy.json).Hash.ToLower()` en
PowerShell, imprime `166075c3...`.

## Ahora cambia uno

Abre `export/receipts.json`, cambia `"decision":"BLOCK"` del recibo 2 por
`"decision":"ALLOW"`, guarda y vuelve a correr la comprobación. Se detiene:

```text
verify-receipt-chain: receipts.json does not match the SHA-256 in the signed manifest: the file was altered or replaced after it was exported
```

Para reescribir el manifiesto y que cuadre se necesita la llave privada del
gate, y no está aquí. Además, la firma de cada recibo cubre su decisión, así
que el recibo editado también fallaría su propia comprobación de firma.
Deshaz el cambio con `git checkout -- export`.

## Lo que este ejemplo no muestra

- **La llave está publicada junto a los recibos.** Eso demuestra que los
  recibos no cambiaron desde que este gate de prueba los firmó. En tu propia
  instalación la llave de firma es tuya, y un auditor recibe la llave
  pública directamente de ti, nunca de la carpeta que está revisando.
- **Un recibo registra la decisión del gate.** No prueba que el agente
  después actuó. Para eso está el permiso de un solo uso que trae cada
  ALLOW: el sistema que paga el siniestro lo canjea justo antes de pagar, y
  un segundo canje se rechaza.
- **El nombre de quien aprueba es el que envía el sistema que aprueba.** El
  gate autentica la credencial (`claims-supervisor`), no a la persona. Dale
  a cada aprobador su propia credencial cuando el registro tenga que nombrar
  a alguien a quien puedas pedirle cuentas.
- **Una sola exportación no muestra recibos cortados del final.** Guarda el
  `manifest.json` y el `manifest.sig` de cada exportación y revisa la
  siguiente con `--previous` ([README del verificador](export/verifier/README.md)),
  o haz que el gate firme [checkpoints](../../README.md#checkpoints) con una
  llave que no puede copiar.
- **Son recibos versión 2, firmados con Ed25519.** Archytan Lite 2.11.0
  también puede firmar cada recibo con ML-DSA-87, una firma poscuántica,
  cuando se le da una llave ML-DSA. Este ejemplo no la usa.

## Haz los tuyos

`bash make-sample.sh` repite todo esto con una llave de firma nueva y deja el
resultado en `out/`. Necesita Docker, curl y Python 3.
