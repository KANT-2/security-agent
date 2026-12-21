import CheckLanguage.Request

/-- Reads one request from standard input and writes one answer. It opens nothing else. -/
def main : IO UInt32 := do
  let request ← (← IO.getStdin).readToEnd
  match CheckLanguage.answer request with
  | .ok json => IO.println json.compress; return 0
  -- Never the message: it may quote the request, and with it a server's values (SEC-04).
  | .error _ => return 2
