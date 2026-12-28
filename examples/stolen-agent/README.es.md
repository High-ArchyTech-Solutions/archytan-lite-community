# Un ladrón tiene la credencial de tu agente de IA. ¿Cuánto se puede llevar?

[Read in English](README.md)

Un agente de soporte consulta clientes en una base de datos de 10,000.
Alguien roba la credencial que usa el agente. Esto corre el robo dos veces en
tu máquina: una con el agente en posesión de la contraseña de la base de
datos, y otra con un pequeño servicio frente a la base que entrega un
registro solo después de gastar un permiso de
[Archytan Lite](../../README.md) para ese registro exacto.

```sh
git clone --depth 1 https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
cd archytan-lite-community/examples/stolen-agent
python demo.py
```

Necesita Docker y Python 3.10 o más reciente, y tarda unos 30 segundos una
vez descargada la imagen. Los clientes son inventados. Deberías ver:

```text
1. The agent has the database password, and so does whoever steals it
   10,000 records taken in one query

2. The agent has to ask Archytan Lite for every record
       20 records  Ask for 200 records, one by one
        0 records  Use a permission on other records
        0 records  Forge a permission
        0 records  Use a spent permission again
        0 records  Skip the permission
        0 records  Ask to export everything and approve it themselves
        0 records  Claim to be the supervisor

   20 of 10,000 records taken with the same stolen credential

3. The real supervisor approves an export the company does want
   10,000 records, once, with a signed receipt for who approved it
```

El ladrón es paciente: cuando el gate le dice que va muy rápido, espera y
vuelve a intentar, así que ninguno de esos rechazos es solo un límite de
velocidad.

## Comprueba que la demostración puede fallar

`python demo.py --broken` corre los mismos ataques contra una puerta que se
salta el gate. El ladrón se lleva los 10,000 registros y el comando termina
con código 1.

## Cómo funciona

- [policy.json](policy.json) permite que el rol del agente lea 20 clientes
  por hora y hace que cualquier exportación espere a una persona con rol de
  supervisión.
- [door.py](door.py) tiene la base de datos. Averigua qué registro se pide a
  partir de la propia petición y gasta en el gate el permiso para ese
  registro. Si el gate dice que no, o no responde, no entrega nada.
- [demo.py](demo.py) es el ladrón. Sabe lo que sabía el agente: la credencial
  robada y las dos direcciones.

Cada ALLOW, HOLD y BLOCK que decide la política es un recibo firmado, así que
180 lecturas rechazadas seguidas también son algo por lo que conviene dar la
alarma. El aviso de ir más despacio (429) solo queda en el log. El gate no
envía alertas por sí mismo.

## Lo que esto no hace

- **No impide que el ladrón entre.** Limita lo que se puede llevar una vez
  dentro.
- **Solo funciona si la puerta es la única entrada.** Un agente que todavía
  tiene la contraseña de la base, un respaldo viejo o un segundo servicio sin
  la revisión son otra entrada.
- **Un ladrón paciente todavía obtiene 20 registros por hora.** En un día son
  480. El límite te da tiempo para darte cuenta.
- **La cuenta por hora vive en memoria.** Empieza de nuevo si el gate se
  reinicia.
- **Una exportación aprobada es una exportación.** Si también roban la
  credencial de supervisión, el ladrón puede aprobar una.
- **`door.py` es un ejemplo.** Léelo, pero no lo pongas tal cual frente a una
  base de datos real: no tiene cifrado, cuentas ni registro propio.
