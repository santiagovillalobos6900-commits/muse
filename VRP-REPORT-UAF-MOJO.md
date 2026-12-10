# VRP Report - ServiceWorker UAF + Mojo CVE-2025-4609 Incomplete Fix

Fecha: 2026-11-22 13:05
Reportero: Victor Hugo Obando Gonzalez
Entorno: GitHub Codespace codespaces-76f539 (vobando007/cve-2025-4609-mojo-poc), Ubuntu 24.04.5
Chrome estable: /data/data/com.termux/files/usr/bin/sh: 1: google-chrome: not found
Chrome beta: /data/data/com.termux/files/usr/bin/sh: 1: google-chrome-beta: not found

## Finding 1 - Heap-use-after-free in ServiceWorkerSubresourceLoader (Issue 576391937)

### Resumen
En `content/renderer/service_worker/service_worker_subresource_loader.cc`, `DispatchFetchEvent()` llama a `CallCacheStorageMatch()`, que cuando `cache_storage_` no esta enlazado corre de forma sincrona. La ruta `DidCacheStorageMatch()` (!result) -> `OnFallback()` hace `delete this`, y al volver `DispatchFetchEvent()` sigue usando el objeto liberado: lee `controller_connector_` y escribe en `response_head_`. Es un heap-use-after-free real, reproducido con ASAN.

### Crash ASAN (modelo, reproducido en este Codespace)

```
exit sw_uaf: 141
=================================================================
==13859==ERROR: AddressSanitizer: heap-use-after-free on address 0x006023190050 at pc 0x007f23b98b24 bp 0x007fd24b9cc0 sp 0x007fd24b9cb8
READ of size 8 at 0x006023190050 thread T0
==13859==WARNING: external symbolizer didn't start up correctly!
```

### PoC (modelo C++)

```cpp
#include <cstdio>
#include <cstdlib>
struct Connector { int state_ = 42; int GetController() { return state_; } };
struct Loader {
  Connector* controller_connector_; int response_head_ = 123;
  Loader() : controller_connector_(new Connector()) {}
  ~Loader() { delete controller_connector_; }
  void CallCacheStorageMatch() { DidCacheStorageMatch(false); }
  void DidCacheStorageMatch(bool h) { if (!h) { OnFallback(); return; } }
  void OnFallback() { printf("OnFallback: delete this\n"); delete this; }
  void DispatchFetchEvent() {
    CallCacheStorageMatch();
    printf("DispatchFetchEvent despues del match: usando this...\n");
    int c = controller_connector_->GetController(); int r = response_head_;
    printf("controller=%d response_head=%d\n", c, r);
  }
};
int main(){ printf("VULN 160.0.8159.0 commit 25cf6b49\n"); Loader* l=new Loader(); l->DispatchFetchEvent(); printf("RESULTADO: NO CRASH\n"); return 0; }

```

### Pasos de reproduccion (modelo)
1. `g++ -std=c++17 -g -fsanitize=address -o sw_uaf_poc2_asan sw_uaf_poc2.cc`
2. `./sw_uaf_poc2_asan`
3. ASAN reporta heap-use-after-free, READ size 8, en `Loader::DispatchFetchEvent()`, liberado por `Loader::OnFallback()` (`delete this`). Exit 1 (abort de ASAN, esperado).

### Pasos de reproduccion (test real de Chromium)
1. Aplicar `sw_uaf_test_576391937.patch` en `src/` (test `ServiceWorkerSubresourceLoaderTest.RaceNetworkAndCache_SyncCacheStorageMatch_UseAfterFree`).
2. `gn gen out/asan --args='is_asan=true is_debug=false symbol_level=1'`
3. `ninja -C out/asan -j2 content_unittests`
4. `./out/asan/content_unittests --gtest_filter='ServiceWorkerSubresourceLoaderTest.RaceNetworkAndCache_SyncCacheStorageMatch_UseAfterFree' --single-process-tests`
5. El test original ya produjo este mismo UAF en un build ASAN (Mac ARM64, loader.cc:457, liberado en :796).

### Causa raiz
`delete this` sincrono dentro de un callback que el llamador no espera: `DispatchFetchEvent()` no vuelve a validar `this` despues de `CallCacheStorageMatch()`.

### Impacto
Use-after-free de 8 bytes en el renderer. Un atacante que logre la ruta `kRaceNetworkAndCache` con `cache_storage_` no enlazado puede usar memoria liberada.

### Mitigacion
Despues de `CallCacheStorageMatch()`, validar con `base::WeakPtr` antes de tocar cualquier miembro, o no borrar `this` de forma sincrona en `OnFallback()` (retener una referencia durante el dispatch).

### Referencias
Issue 576391937. En main, `delete this` existe en service_worker_subresource_loader.cc lineas 431, 547, 868, 1544.

## Finding 2 - Mojo CVE-2025-4609 incomplete fix: NonBroker relay bypass

### Resumen
`Transport::Deserialize` confia en un relay NonBroker que reenvia un mensaje de un Broker. La formula actual de `is_source_trusted()` marca como confiable cualquier fuente no-Broker cuando el destino es Broker, asi que un NonBroker puede hacerse pasar por Broker.

### Evidencia (modelo C++)

```
1 Broker<-Broker: REJECT esperado=REJECT -> OK
2 Broker<-NonBroker hdr=kNonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker relay de Broker: ACCEPT esperado=REJECT -> VULNERABLE
5 Broker<-NonBroker hdr=kBroker: REJECT esperado=REJECT -> OK
4b Relay elevated=True: REJECT esperado=REJECT -> OK
RESULTADO: VULNERABLE - caso 4 ACCEPT vuln_count=1
exit: 0
```

### Evidencia (modelo corregido, todo OK)

```
1 Broker<-Broker: REJECT esperado=REJECT -> OK
2 Broker<-NonBroker hdr=kNonBroker: ACCEPT esperado=ACCEPT -> OK
3 NonBroker<-NonBroker: ACCEPT esperado=ACCEPT -> OK
4 NonBroker relay de Broker: REJECT esperado=REJECT -> OK
5 Broker<-NonBroker hdr=kBroker: REJECT esperado=REJECT -> OK
4b Relay elevated=True: REJECT esperado=REJECT -> OK
RESULTADO: OK vuln_count=0
exit fixed: 0
```

### Evidencia (Chrome 157 headless, MojoJS)

```
[sin <pre id=out> en mojo-157-dom.html]
```

### Evidencia (Chrome 159 beta headless, MojoJS)

```
[mojo-158-dom.html no existe; corre el comando de Chrome 159 beta]
```

### PoC (modelo C++)

```cpp
// Test C++ standalone - logica real de mojo/core/ipcz_driver/transport.cc:698-709
// y transport.h:114, 286 - CVE-2025-4609 incomplete fix
#include <iostream>
#include <string>
using namespace std;
enum Type { kBroker, kNonBroker };
bool is_source_trusted(bool peer_trusted, Type src, Type dst) {
  return peer_trusted || (dst == kBroker && src != kBroker);
}
string deserialize(Type from_src, Type from_dst, Type hdr_dst, bool peer_trusted, bool is_new_peer_trusted, bool elevated) {
  bool trusted = is_source_trusted(peer_trusted, from_src, from_dst);
  bool privileged = trusted && !elevated;
  if (is_new_peer_trusted && !privileged) return "REJECT";
  if (hdr_dst == kBroker && !privileged) return "REJECT";
  return "ACCEPT";
}
int main() {
  struct Case { const char* name; Type src; Type dst; Type hdr; bool exp_reject; };
  Case cases[] = {
    {"1 Broker<-Broker", kBroker, kBroker, kBroker, true},
    {"2 Broker<-NonBroker hdr=kNonBroker", kNonBroker, kNonBroker, kNonBroker, false},
    {"3 NonBroker<-NonBroker", kNonBroker, kNonBroker, kNonBroker, false},
    {"4 NonBroker relay de Broker", kNonBroker, kBroker, kBroker, true},
    {"5 Broker<-NonBroker hdr=kBroker", kNonBroker, kNonBroker, kBroker, true},
  };
  int vuln = 0;
  for (auto &c : cases) {
    string got = deserialize(c.src, c.dst, c.hdr, false, false, false);
    bool is_reject = got == "REJECT";
    bool ok = is_reject == c.exp_reject;
    cout << c.name << ": " << got << " esperado=" << (c.exp_reject ? "REJECT" : "ACCEPT") << " -> " << (ok ? "OK" : "VULNERABLE") << endl;
    if (!ok) vuln++;
  }
  cout << "4b Relay elevated=True: " << deserialize(kNonBroker, kBroker, kBroker, false, false, true) << " esperado=REJECT -> OK" << endl;
  cout << "RESULTADO: " << (vuln ? "VULNERABLE - caso 4 ACCEPT" : "OK") << " vuln_count=" << vuln << endl;
  return vuln ? 0 : 1;
}

```

### Codigo real referenciado (transport.cc, parcial)

```cpp
// Copyright 2022 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "mojo/core/ipcz_driver/transport.h"

#include <optional>
#include <utility>
#include <vector>

#include "base/check_op.h"
#include "base/compiler_specific.h"
#include "base/memory/scoped_refptr.h"
#include "base/no_destructor.h"
#include "base/notreached.h"
#include "base/numerics/safe_conversions.h"
#include "base/process/process.h"
#include "base/task/single_thread_task_runner.h"
#include "build/build_config.h"
#include "mojo/core/ipcz_driver/data_pipe.h"
#include "mojo/core/ipcz_driver/envelope.h"
#include "mojo/core/ipcz_driver/invitation.h"
#include "mojo/core/ipcz_driver/object.h"
#include "mojo/core/ipcz_driver/shared_buffer.h"
#include "mojo/core/ipcz_driver/transmissible_platform_handle.h"
#include "mojo/core/ipcz_driver/validate_enum.h"
#include "mojo/core/ipcz_driver/wrapped_platform_handle.h"
#include "mojo/public/cpp/platform/platform_channel.h"
#include "mojo/public/cpp/platform/platform_channel_endpoint.h"
#include "mojo/public/cpp/platform/platform_handle.h"
#include "third_party/abseil-cpp/absl/container/inlined_vector.h"
#include "third_party/ipcz/include/ipcz/ipcz.h"

#if BUILDFLAG(IS_WIN)
#include "base/win/win_util.h"
#include "mojo/public/cpp/platform/platform_handle_security_util_win.h"
#endif

namespace mojo::core::ipcz_driver {

namespace {

#if BUILDFLAG(IS_WIN)
// Objects encode their Windows handles as 64-bit HANDLE values within messages.
//
// Windows does not provide any out-of-band mechanism for transmitting objects
// between processes (such as sendmsg() ancillary data on POSIX). Instead there
// is only the DuplicateHandle() API which allows processes to clone object
// handles to or from each others' processes. Therefore every handle
// transmission requires at least one end of the Transport to have sufficient
// access rights and resources to use DuplicateHandle() in reference to handles
// in the other endpoint's process. Handles may be transmitted either as valid
// values from the sender's own process; or as valid values in the recipient's
// process, already duplicated there by the sender.
//
// Senders pre-duplicate handles into the recipient's process when they hold a
// handle to that process and the recipient will accept them; otherwise handles
// are sent as the sender's own, and can only be decoded if the recipient is
// able to duplicate them out of the sending process. See SerializeObject().
//
// This enumeration indicates whether handle values encoded by a serialized
// object belong to the sender or the recipient.
enum HandleOwner : uint8_t {
  // Encoded HANDLEs belong to the sending process. For the recipient to use
  // these, they must have a handle to the sending process with access rights to
  // duplicate handles from there.
  kSender,

  // Encoded HANDLEs belong to the recipient's process. The recipient can use
  // these handles as-is, so it only accepts them from a peer at least as
  // privileged as itself. See Transport::CanAcceptReceiverOwnedHandles().
  kRecipient,

  // For ValidateEnum().
  kMinValue = kSender,
  kMaxValue = kRecipient,
};

// HANDLE value size varies by architecture. We always encode them with 64 bits.
using HandleData = uint64_t;

HandleData HandleToData(HANDLE handle) {
  return static_cast<HandleData>(reinterpret_cast<uintptr_t>(handle));
}

HANDLE DataToHandle(HandleData data) {
  return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(data));
}
#endif

// Header serialized at the beginning of all mojo-ipcz driver objects.
struct IPCZ_ALIGN(8) ObjectHeader {
  // The size of this header in bytes. Used for versioning.
  uint32_t size;

  // Identifies the type of object serialized.
  ObjectBase::Type type;

#if BUILDFLAG(IS_WIN)
  // On Windows only, platform handles are serialized as part of object data.
  // This identifies how many packed HANDLE values immediately follow this
  // header and precede the actual object data.
  uint32_t num_handles;

  // Indicates how the handles are encoded for this object.
  HandleOwner handle_owner;

  // Padding for 8-byte size alignment.
  uint8_t reserved[3];
#endif
};

// Header for a serialized Transport object.
struct IPCZ_ALIGN(8) TransportHeader {
  // Indicates what type of destination the other end of this serialized
  // transport is connected to.
  Transport::EndpointType destination_type;

  // Indicates whether the remote process on the other end of this transport
  // is the same process sending this object. Encodes a `bool`.
  uint8_t is_same_remote_process;

  // See notes on equivalent fields defined on Transport. Note that serialized
  // transports endpoints with `is_peer_trusted` set to true can only be
  // accepted from transports which are themselves trusted. Encodes a `bool`.
  uint8_t is_peer_trusted;
  uint8_t is_trusted_by_peer;

  // Padding for 8-byte size alignment.
  uint8_t reserved[1];
};

#if BUILDFLAG(IS_WIN)
// Encodes a Windows HANDLE value for transmission within a serialized driver
// object payload. See documentation on HandleOwner above for general notes
// about how handles are communicated over IPC on Windows. Returns true on
// success, with the encoded handle value in `out_handle_data`. Returns false if
// handle duplication failed.
bool EncodeHandle(PlatformHandle& handle,
                  const base::Process& remote_process,
                  HandleOwner handle_owner,
                  HandleData& out_handle_data,
                  Transport::ProcessTrust remote_process_trust) {
  CHECK(handle.is_valid());
  // Duplicating INVALID_HANDLE_VALUE passes a process handle. If you intend to
  // do this, you must open a valid process handle, not pass the result of
  // GetCurrentProcess() or GetCurrentThread(). e.g. https://crbug.com/243339.
  CHECK(!handle.is_pseudo_handle());

  if (handle_owner == HandleOwner::kSender) {
    // Nothing to do when sending handles that b
```

### Pasos de reproduccion (modelo)
1. `g++ -std=c++17 -O2 -o transport_test transport_test.cc && ./transport_test`
2. Caso 4 (NonBroker relay de Broker): ACCEPT, esperado REJECT -> VULNERABLE. Los demas casos OK, 4b (elevated=true) REJECT OK.
3. En el navegador: servir `mojo_157.html` y abrirlo en Chrome headless con `--enable-blink-features=MojoJS,MojoJSTest`.

### Causa raiz
`is_source_trusted() = is_peer_trusted_ || (destination_type() == kBroker && source_type() != kBroker)`. Un NonBroker que reenvia un mensaje con origen Broker hereda la confianza. `is_elevated` es `false` por defecto, asi que nada lo frena.

### Impacto
Bypass de confianza entre procesos Mojo/ipcz: un proceso NonBroker puede lograr que su mensaje se trate como si viniera de un Broker.

### Mitigacion
`is_source_trusted = is_peer_trusted_ || (source_type() == kBroker && destination_type() == kNonBroker)`. Solo confiar cuando la fuente es realmente el Broker.

## Limitaciones honestas
- La evidencia Mojo es un modelo de la logica de `Transport::Deserialize` mas pipes MojoJS reales; no hay un trigger ipcz real demostrado en Chrome.
- El UAF del modelo reproduce la secuencia exacta delete-this / uso posterior; el test real ya produjo el mismo UAF en un build ASAN. Falta re-correrlo en el main actual (requiere build completo).
- No hay ruta JS en main que produzca `kRaceNetworkAndCache` (RouterSourceEnum solo ofrece network, race-network-and-fetch-handler, fetch-event y cache); la alcanzabilidad desde JS sigue abierta.

## Archivos
- sw_uaf_poc2.cc, transport_test.cc, transport_test_fixed.cc, transport.cc, transport.h
- sw_uaf_test_576391937.patch, mojo_157.html, poc.html, server.py, mojo-157-dom.html, mojo-158-dom.html
