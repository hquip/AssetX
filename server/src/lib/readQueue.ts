/** The read pool has three connections; LISTEN owns one. Keep at most two
 * handlers active instead of letting a batch expire while waiting for a pool slot. */
export class ReadQueue {
  private active=0;
  private waiting:Array<()=>void>=[];
  constructor(private concurrency=2,private limit=64){}
  run<T>(work:()=>Promise<T>):Promise<T>{
    if(this.active+this.waiting.length>=this.limit)return Promise.reject(Object.assign(new Error('查询队列繁忙，请稍后重试'),{statusCode:503}));
    return new Promise<T>((resolve,reject)=>{
      this.waiting.push(()=>{this.active++;Promise.resolve().then(work).then(resolve,reject).finally(()=>{this.active--;this.pump();});});
      this.pump();
    });
  }
  private pump(){while(this.active<this.concurrency&&this.waiting.length)this.waiting.shift()!();}
}
