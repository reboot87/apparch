// Single entry point for the test binary. Each test file registers its cases
// through APPARCH_TEST_CASE's static initializers, so linking the objects is
// enough to collect them.
#include "foundation/diagnostics/test.hpp"

int main() { return apparch::foundation::test::run_all(); }
