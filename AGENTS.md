# Objectiveweb Auth Instructions

## Application Integration
- Configure `Objectiveweb\Auth` with the host application’s authentication settings. With Objectiveweb Router, register it as a shared service using `$app->addRule(Auth::class, ...)` before dispatch and type-hint `Auth` in constructors so Dice supplies the shared instance.
- If the application customizes authentication error responses, register a callback for the relevant exception class using `Router::addSerializer(...)` before dispatch.
