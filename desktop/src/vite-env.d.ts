// Raw-text imports (e.g. the EFF wordlist shared with the Rust core).
declare module "*?raw" {
  const content: string;
  export default content;
}

declare module "*.png" {
  const src: string;
  export default src;
}
