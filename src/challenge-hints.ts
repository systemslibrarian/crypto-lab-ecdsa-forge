import type { StudentHints } from 'crypto-lab-hidden-bit/experiments';

/**
 * Three hints per Challenge exercise, by exercise id. The shared panel opens them
 * one at a time, above the worked solution, and only when the student asks.
 * `look` only points at something, `idea` names the property, and `outline` gives
 * the method in words. No hint is code.
 */
export const HINTS = {
  'ecdsa-reuse': {
    look: 'Sign two different messages and compare the two signatures. Which value is the same in both, and why?',
    idea: 'Both signatures use the same k: s1·k = z1 + r·d and s2·k = z2 + r·d, modulo n. Subtract one equation from the other, and d disappears.',
    outline: 'Work modulo n all the time. The difference gives k = (z1 − z2) / (s1 − s2). Put k back into the first equation to get d = (s1·k − z1) / r. To divide by a number, multiply by its inverse, which Python gives you as pow(x, -1, n). Return d as exactly 32 bytes.',
  },
  'ecdsa-counter': {
    look: 'No r value repeats here. But you know exactly how each nonce differs from the one before it.',
    idea: 'Write the second equation with k + 1 in place of k. You still have two linear equations with only two unknowns, k and d.',
    outline: 'The equations are s1·k = z1 + r1·d and s2·(k + 1) = z2 + r2·d, modulo n. Multiply the first by s2 and the second by s1, and subtract, so that k disappears. Solve what is left for d. To divide, multiply by the inverse modulo n.',
  },
  'ecdsa-rfc6979': {
    look: 'Count the equations and the unknowns. Each new signature adds one equation. What else does it add?',
    idea: 'Every signature has its own nonce, and you know nothing that links two of them. Four signatures give four equations with five unknowns.',
    outline: 'No known method finds d from this data in the time you have. Run your program for related nonces here and see that it wins no games. Then say which step of its algebra no longer holds.',
  },
} as const satisfies Readonly<Record<string, StudentHints>>;
