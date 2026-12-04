// Reproduction derived from GCC commit aaa8351f4d2e636f9680a1f0a8ebc2f0a60611e6.
#include <ext/pb_ds/priority_queue.hpp>
#include <functional>

bool is_odd(int value) { return value & 1; }

int main() {
  using __gnu_pbds::binary_heap_tag;
  using __gnu_pbds::priority_queue;
  priority_queue<int, std::less<int>, binary_heap_tag> queue;
  queue.push(1);
  queue.push(2);
  queue.push(3);
  queue.erase_if(&is_odd);
  queue.clear();
}
