declare module 'deasync' {
  export function loopWhile(predicate: () => boolean): void;
  const deasync: { loopWhile: typeof loopWhile };
  export default deasync;
}
