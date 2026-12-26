import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
const keys = ['DB_PASSWORD','ADMIN_PASSWORD','ANALYST_PASSWORD','VIEWER_PASSWORD','SOURCE_KEY']
writeFileSync('.env',keys.map(k=>k+'='+randomBytes(24).toString('hex')).join('\n')+'\nDEMO=1\n',{flag:'wx',mode:0o600})
console.log('Local demo credentials created in .env. Keep this file private.')

