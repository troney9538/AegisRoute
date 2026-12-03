#include <aegis/control/native_controller_sessions.hpp>

// Compile the production session dispatcher with the Controller target.
// Listener creation and authenticated session enrollment are separate runtime
// integration steps. This translation unit does not announce service readiness.
static_assert(aegis::control::NativeControllerSessions::capacity == 128);
