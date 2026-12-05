# Exceptions

Every error raised by hwntools derives from `HwnError`. Some also derive from the matching
built-in exception (`TimeoutError`, `ValueError`, `FileNotFoundError`), so generic handlers keep
working. Module-specific errors (`OpenOCDError`, `FlashromError`, `ToolError`) derive from
`HwnError` as well.

::: hwntools.exceptions
