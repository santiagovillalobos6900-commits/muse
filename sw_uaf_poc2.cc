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
