import { BREACHED_PASSWORD_LIST_ENTRIES, BREACHED_PASSWORD_LIST_VERSION } from './breached-passwords.ts'

/**
 * Password checks run entirely offline. The versioned SecLists breach-derived
 * corpus is pinned in source control; no candidate password leaves this process.
 */
export const COMMON_PASSWORD_BLOCKLIST_VERSION = '2027-01'
export const BREACHED_PASSWORD_BLOCKLIST_VERSION = BREACHED_PASSWORD_LIST_VERSION

const commonPasswords = [
  '123456', '123456789', '12345678', '12345', '1234567890', '123123', '111111', '000000',
  'qwerty', 'qwerty123', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1q2w3e4r', '1qaz2wsx',
  'password', 'password1', 'password123', 'password1234', 'password!', 'newpassword123', 'anotherpassword1', 'passw0rd', 'p@ssw0rd',
  'letmein', 'welcome', 'welcome1', 'welcome123', 'admin', 'admin123', 'administrator',
  'changeme', 'default', 'guest', 'root', 'login', 'secret', 'iloveyou', 'sunshine', 'football',
  'baseball', 'trustno1', 'monkey', 'dragon', 'princess', 'shadow', 'superman', 'whatever',
  'freedom', 'michael', 'jennifer', 'charlie', 'computer', 'internet', 'whatever1', 'starwars',
  'whatever123', 'mustang', 'access', 'master', 'hello123', 'lovely', 'pokemon', 'hottie',
  'cheese', 'ginger', 'summer', 'winter', 'spring', 'autumn', 'flower', 'flower1', 'matrix',
  'batman', 'thomas', 'jordan', 'andrew', 'daniel', 'jessica', 'ashley', 'nicole', 'tigger',
  'cookie', 'coffee', 'chocolate', 'passw0rd!', 'p@ssword', 'qwerty!@#', 'asdf1234', 'abc12345',
  'abc123456', '987654321', 'iloveyou1', 'football1', 'baseball1', 'sunshine1', 'princess1',
  'welcomehome', 'letmeinplease', 'mypassword', 'mysecret', 'secret123', 'secretpassword',
  'passwordplease', 'changemeplease', 'correcthorsebatterystaple', 'driftheal', 'driftheal123',
  'senha123', 'senha1234', 'parola123', 'motdepasse', 'contraseña', 'contraseña123', 'qwertz',
  'passwort', 'passwort123', 'passwort1', 'hallo123', 'bonjour123', 'salut1234', 'hola12345',
  'sakura123', 'tokyo2020', 'ichliebedich', 'tequiero', 'je-taime', 'japancool', 'dragonball',
  'naruto123', 'pokemon123', 'minecraft', 'minecraft1', 'playstation', 'playstation1',
  'letmein1', 'welcome2024', 'welcome2025', 'welcome2026', 'password2024', 'password2025',
  'password2026', 'admin2024', 'admin2025', 'admin2026', 'qwerty2024', 'qwerty2025', 'qwerty2026',
  'driftheal proxy', 'drifthealproxy', 'driftheal-proxy', 'driftheal_proxy', 'drifthealproxy.com',
  'sametesr1997',
]

const numericRoots = [
  'password', 'passw0rd', 'p@ssw0rd', 'welcome', 'letmein', 'iloveyou', 'sunshine', 'football',
  'baseball', 'princess', 'superman', 'whatever', 'trustno1', 'michael', 'jennifer', 'charlie',
  'shadow', 'master', 'dragon', 'monkey', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qwerty123',
  'abc12345', 'computer', 'internet', 'starwars', 'changeme', 'secret', 'flower', 'matrix',
  'batman', 'pokemon', 'minecraft', 'driftheal', 'passwort', 'motdepasse', 'sakura', 'bonjour',
]

const commonPasswordSet = new Set(commonPasswords)
const breachedPasswordSet = new Set<string>(BREACHED_PASSWORD_LIST_ENTRIES.map((password) => password.toLowerCase()))
for (const root of numericRoots) {
  for (let suffix = 0; suffix < 100; suffix += 1) {
    commonPasswordSet.add(`${root}${suffix}`)
  }
}
for (const password of breachedPasswordSet) commonPasswordSet.add(password)

export const COMMON_PASSWORD_BLOCKLIST_SIZE = commonPasswordSet.size

export function isCommonPassword(password: string): boolean {
  return commonPasswordSet.has(password.toLowerCase())
}
