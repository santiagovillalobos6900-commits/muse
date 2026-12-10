# Google VRP - CVE-2025-4609 Incomplete Fix - Mojo ipcz Transport Relay Bypass

## Resumen
Transport::Deserialize en mojo/core/ipcz_driver/transport.cc sigue aceptando un transporte destino kBroker reenviado por un NonBroker. El parche actual arregla Broker-Broker, pero no el relay NonBroker.

## Version afectada
Commit: 87b0595e60bdf6564eddc20fbc4906d756928946 Fecha: 2026-11-07 Autor: Ryan Diaz Mensaje: [x64-stack-align] Pad call args, tail calls and OOL calls
#define V8_MAJOR_VERSION 15
#define V8_MINOR_VERSION 9

- Chromium main, mojo/core/ipcz_driver/transport.cc y transport.h
- V8 15.9, commit 87b0595e60bdf6564eddc20fbc4906d756928946, 2026-11-07

## Causa raiz
is_source_trusted() = is_peer_trusted_ || (destination_type()==kBroker && source_type()!=kBroker). is_elevated_ es false por defecto, asi que is_source_at_least_as_privileged() = is_source_trusted() en el caso normal.

## Codigo real
transport.cc-696-  // elevated endpoint does not trust a less-privileged peer (e.g. the broker
transport.cc-697-  // which invited it) to vouch for other transports.
transport.cc-698-  const bool is_source_at_least_as_privileged =
transport.cc:699:      from_transport.is_source_trusted() && !from_transport.is_elevated();
transport.cc-700-
transport.cc-701-  const bool is_new_peer_trusted = header.is_peer_trusted;
transport.cc-702-  const bool is_trusted_by_peer = header.is_trusted_by_peer;
--
transport.h-111-  // otherwise the peer must be explicitly trusted via is_peer_trusted(). When
transport.h-112-  // both endpoints are brokers, the peer being a broker does not by itself
transport.h-113-  // confer any trust on this end.
transport.h:114:  bool is_source_trusted() const {
transport.h-115-    return is_peer_trusted_ ||
transport.h-116-           (destination_type() == kBroker && source_type() != kBroker);
transport.h-117-  }
--
transport.h-266-  // Indicates whether the remote transport endpoint is "trusted" by this
transport.h-267-  // endpoint, e.g. to send pre-duplicated handles on Windows or broker-destined
transport.h-268-  // transports. A non-broker implicitly trusts its broker regardless of this
transport.h:269:  // bit; see is_source_trusted() and CanAcceptReceiverOwnedHandles().
transport.h-270-  bool is_peer_trusted_ = false;
transport.h-271-
transport.h-272-  // Indicates whether this endpoint is "trusted" by the remote endpoint. In
    Transport& from_transport,
    base::span<const uint8_t> data,
    base::span<PlatformHandle> handles) {
  if (data.size() < sizeof(TransportHeader) || handles.size() < 1) {
    return nullptr;
  }

  const auto& header = *reinterpret_cast<const TransportHeader*>(data.data());
  // Reject transports with out of range enum value in destination_type.
  if (!ValidateEnum(header.destination_type)) {
    return nullptr;
  }

  // A non-broker implicitly trusts its broker; otherwise the peer must be
  // explicitly trusted. When both endpoints are brokers, the peer being a
  // broker does not by itself confer any trust on this end. Additionally, an
  // elevated endpoint does not trust a less-privileged peer (e.g. the broker
  // which invited it) to vouch for other transports.
  const bool is_source_at_least_as_privileged =
      from_transport.is_source_trusted() && !from_transport.is_elevated();

  const bool is_new_peer_trusted = header.is_peer_trusted;
  const bool is_trusted_by_peer = header.is_trusted_by_peer;

  if (is_new_peer_trusted && !is_source_at_least_as_privileged) {
    // Untrusted transports cannot send us trusted transports.
    return nullptr;
  }

  if (header.destination_type == kBroker && !is_source_at_least_as_privileged) {
    // Do not accept broker connections from untrusted transports.
    return nullptr;
  }

  // A peer may choose the new transport's remote process, by attaching a
  // process handle or by claiming the process is its own. Honor either only if
  // allowed; otherwise an attached handle is closed along with `handles`.
  base::Process process;
  if (from_transport.CanAcceptRemoteProcessFromPeer()) {
#if BUILDFLAG(IS_WIN)
    if (handles.size() >= 2) {
      process = base::Process(handles[1].ReleaseHandle());
    }
#endif
    if (header.is_same_remote_process &&
        from_transport.remote_process().IsValid()) {
      process = from_transport.remote_process().Duplicate();
    }
  }
  auto transport =
      Create({.source = from_transport.source_type(),
              .destination = header.destination_type},
             PlatformChannelEndpoint(std::move(handles[0])), std::move(process),
             from_transport.remote_process_trust());
  transport->set_is_peer_trusted(is_new_peer_trusted);
  transport->set_is_trusted_by_peer(is_trusted_by_peer);

  // A transport adopted by an elevated endpoint is likewise elevated relative
  // to its peer, which was introduced by a less-privileged node.
  transport->set_is_elevated(from_transport.is_elevated());

  // Inherit the IO task used by the receiving Transport. Deserialized
  // transports are always adopted by the receiving node, and we want any given
  // node to receive all of its transports' I/O on the same thread.
  transport->OverrideIOTaskRunner(from_transport.io_task_runner_);

  return transport;
}

bool Transport::IsIpczTransport() const {
  return true;
}

void Transport::OnChannelMessage(
    const void* payload,
    size_t payload_size,
    std::vector<PlatformHandle> handles,
    scoped_refptr<ipcz_driver::Envelope> envelope) {
  absl::InlinedVector<IpczDriverHandle, 2> driver_handles(handles.size());
  for (size_t i = 0; i < handles.size(); ++i) {
    driver_handles[i] = TransmissiblePlatformHandle::ReleaseAsHandle(


## PoC poc_mojo.py
=== Parche actual (flawed) ===
1 Broker<-Broker: ACCEPT esperado=ACCEPT -> OK
2 Broker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker B relay bypass: ACCEPT esperado=REJECT -> VULNERABLE - salta el parche
5 NonBroker directo hdr=kBroker: REJECT esperado=REJECT -> OK
6 Broker<-NonBroker peer_trusted: ACCEPT esperado=REJECT -> VULNERABLE - salta el parche

=== Fix propuesto (sender autenticado) ===
1 Broker<-Broker: ACCEPT esperado=ACCEPT -> OK
2 Broker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker B relay bypass: REJECT esperado=REJECT -> OK
5 NonBroker directo hdr=kBroker: REJECT esperado=REJECT -> OK
6 Broker<-NonBroker peer_trusted: REJECT esperado=REJECT -> OK

RESULTADO: La PoC SALTA el parche. El caso 4, relay, es aceptado.


## PoC poc_mojo_real.py
1 Broker<-Broker: REJECT esperado=REJECT -> OK
2 Broker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker B relay bypass: ACCEPT esperado=REJECT -> VULNERABLE - salta el parche
5 NonBroker directo hdr=kBroker: ACCEPT esperado=REJECT -> VULNERABLE - salta el parche
6 Broker<-NonBroker peer_trusted: ACCEPT esperado=ACCEPT -> OK

Si el caso 4 sigue en ACCEPT, el relay sigue saltando el parche nuevo.


## PoC poc_mojo_final.py
1 Broker recibe de Broker: REJECT esperado=REJECT -> OK
2 Broker recibe de NonBroker, hdr=kNonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker recibe de NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker recibe relay de Broker: ACCEPT esperado=REJECT -> VULNERABLE
5 Broker recibe de NonBroker, hdr=kBroker: REJECT esperado=REJECT -> OK
4b Relay pero elevated=True: REJECT esperado=REJECT -> OK


Resultado clave: caso 4 NonBroker recibe relay de Broker = ACCEPT, esperado REJECT -> VULNERABLE.

## Impacto
Un NonBroker comprometido puede reflejar un transporte iniciado por el broker y hacer que otro NonBroker lo acepte como transporte broker, con fuga de handles como en CVE-2025-4609.

## Fix propuesto
No derivar confianza de destination_type(). Exigir is_peer_trusted explicito para hdr=kBroker, o marcar como elevated / no reutilizable un transporte recibido y reenviado por un tercero.

## Sistema
Sat Nov  7 03:01:00 UTC 2026
Linux codespaces-88e0f4 6.8.0-1064-azure #72~22.04.1-Ubuntu SMP Wed Jul 22 23:39:45 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
4
               total        used        free      shared  buff/cache   available
Mem:            15Gi       2.3Gi       719Mi        65Mi        13Gi        13Gi
Swap:             0B          0B          0B
Filesystem      Size  Used Avail Use% Mounted on
overlay          32G   22G  8.5G  72% /

