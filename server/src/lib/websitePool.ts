/** Fixed concurrency with replenishment as each request finishes, rather than batch barriers. */
export class WebsiteCheckPool {
  private active=new Set<Promise<void>>();
  constructor(private onError:(error:unknown)=>void){}
  get size(){return this.active.size;}
  run(work:()=>Promise<void>){
    const task=Promise.resolve().then(work).catch(this.onError).finally(()=>this.active.delete(task));
    this.active.add(task);
  }
  async wait(milliseconds=500){
    let timer:ReturnType<typeof setTimeout>|undefined;
    try {await Promise.race([...this.active,new Promise<void>(resolve=>{timer=setTimeout(resolve,milliseconds);})]);}
    finally {if(timer)clearTimeout(timer);}
  }
  async drain(){await Promise.allSettled([...this.active]);}
}
