export function base64_url_encode(input) {
  // as UTF-8, like the server: btoa alone fails for user names such as Александра
  let output = btoa(String.fromCharCode(...new TextEncoder().encode(input)))
  output = output.replaceAll('+', '.')
  output = output.replaceAll('/', '_')
  output = output.replaceAll('=', '-')
  return output
}

export function base64_url_decode(input) {
  let output = input.replaceAll('-', '=')
  output = output.replaceAll('_', '/')
  output = output.replaceAll('.', '+')
  return new TextDecoder().decode(Uint8Array.from(atob(output), (c) => c.charCodeAt(0)))
}