import type { ReactNode } from 'react'

export const metadata = { title: 'OORT BFF reference' }

export default function RootLayout ({ children }: { children: ReactNode }): ReactNode {
  return (
    <html lang="pt-BR">
      <body>{children}</body>
    </html>
  )
}
